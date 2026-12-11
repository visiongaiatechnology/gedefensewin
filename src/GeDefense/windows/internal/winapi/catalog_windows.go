// STATUS: DIAMANT VGT SUPREME
//go:build windows

package winapi

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"syscall"
	"unsafe"
)

// CodeSignatureStatus classifies how a verified binary carries its signature.
type CodeSignatureStatus string

const (
	CodeSigEmbedded   CodeSignatureStatus = "embedded"
	CodeSigCatalog    CodeSignatureStatus = "catalog"
	CodeSigUnsigned   CodeSignatureStatus = "unsigned"
	CodeSigInvalid    CodeSignatureStatus = "invalid"
	CodeSigUnverified CodeSignatureStatus = "unverified"

	wtdChoiceCatalog     = 2
	wtdStateActionVerify = 1
	wtdStateActionClose  = 2
	trustENoSignature    = 0x800B0100
	cryptCATMaxCatalogs  = 16
	cryptCATMaxHashBytes = 256
	cryptCATMaxPathUTF16 = 260
)

// CodeSignatureInfo holds the verified two-stage Authenticode / Windows
// Catalog verification outcome.
type CodeSignatureInfo struct {
	Status  CodeSignatureStatus
	Trusted bool
	Detail  string
}

var (
	procCryptCATAdminAcquireContext2         = wintrustDLL.NewProc("CryptCATAdminAcquireContext2")
	procCryptCATAdminAcquireContext          = wintrustDLL.NewProc("CryptCATAdminAcquireContext")
	procCryptCATAdminReleaseContext          = wintrustDLL.NewProc("CryptCATAdminReleaseContext")
	procCryptCATAdminCalcHashFromFileHandle2 = wintrustDLL.NewProc("CryptCATAdminCalcHashFromFileHandle2")
	procCryptCATAdminCalcHashFromFileHandle  = wintrustDLL.NewProc("CryptCATAdminCalcHashFromFileHandle")
	procCryptCATAdminEnumCatalogFromHash     = wintrustDLL.NewProc("CryptCATAdminEnumCatalogFromHash")
	procCryptCATAdminReleaseCatalogContext   = wintrustDLL.NewProc("CryptCATAdminReleaseCatalogContext")
	procCryptCATCatalogInfoFromContext       = wintrustDLL.NewProc("CryptCATCatalogInfoFromContext")
)

// driverActionVerifyGUID is DRIVER_ACTION_VERIFY
// (F750E6C3-38EE-11d1-85E5-00C04FC295EE).
var driverActionVerifyGUID = trustGUID{
	Data1: 0xF750E6C3,
	Data2: 0x38EE,
	Data3: 0x11d1,
	Data4: [8]byte{0x85, 0xE5, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE},
}

// winTrustCatalogInfo mirrors WINTRUST_CATALOG_INFO (wintrust.h).
type winTrustCatalogInfo struct {
	cbStruct             uint32
	dwCatalogVersion     uint32
	pcwszCatalogFilePath *uint16
	pcwszMemberTag       *uint16
	pcwszMemberFilePath  *uint16
	hMemberFile          uintptr
	pbCalculatedFileHash *byte
	cbCalculatedFileHash uint32
	pcCatalogContext     uintptr
	hCatAdmin            uintptr
}

// catalogInfoStruct mirrors CATALOG_INFO (mscat.h).
type catalogInfoStruct struct {
	cbStruct    uint32
	catalogFile [cryptCATMaxPathUTF16]uint16
}

// winTrustCatalogData mirrors WINTRUST_DATA with unionChoice pointing to pCatalog.
type winTrustCatalogData struct {
	cbStruct           uint32
	policyCallbackData uintptr
	sipClientData      uintptr
	uiChoice           uint32
	revocationChecks   uint32
	unionChoice        uint32
	catalog            *winTrustCatalogInfo
	stateAction        uint32
	wvtStateData       uintptr
	urlReference       *uint16
	provFlags          uint32
	uiContext          uint32
	signatureSettings  uintptr
}

// VerifyCodeSignature checks embedded Authenticode first and falls back to the
// Windows system catalog database (CryptCATAdmin / WTD_CHOICE_CATALOG) so
// legitimate catalog-signed inbox drivers are recognized accurately without
// weakening VerifyAuthenticode for launched executables.
func VerifyCodeSignature(localPath string) (CodeSignatureInfo, error) {
	clean, err := validateAuthenticodePath(localPath)
	if err != nil {
		return CodeSignatureInfo{Status: CodeSigUnverified, Trusted: false, Detail: err.Error()}, err
	}
	file, _, err := OpenRegularFileNoReparse(clean)
	if err != nil {
		return CodeSignatureInfo{Status: CodeSigUnverified, Trusted: false, Detail: err.Error()}, fmt.Errorf("authenticode: %w", err)
	}
	defer func() { _ = file.Close() }()
	if err := verifyResolvedFilePath(clean, file); err != nil {
		return CodeSignatureInfo{Status: CodeSigInvalid, Trusted: false, Detail: err.Error()}, err
	}

	embeddedErr := winVerifyTrustFile(clean, file.Fd())
	if embeddedErr == nil {
		return CodeSignatureInfo{Status: CodeSigEmbedded, Trusted: true}, nil
	}

	catPath, catErr := verifyThroughWindowsCatalog(clean, file.Fd())
	if catErr == nil {
		return CodeSignatureInfo{Status: CodeSigCatalog, Trusted: true, Detail: catPath}, nil
	}

	if strings.Contains(strings.ToUpper(embeddedErr.Error()), fmt.Sprintf("0X%08X", trustENoSignature)) {
		return CodeSignatureInfo{Status: CodeSigUnsigned, Trusted: false, Detail: embeddedErr.Error()}, embeddedErr
	}
	return CodeSignatureInfo{Status: CodeSigInvalid, Trusted: false, Detail: embeddedErr.Error()}, embeddedErr
}

// VerifyDriverSignature checks embedded and Windows catalog signatures and
// returns nil only when one succeeds.
func VerifyDriverSignature(localPath string) error {
	_, err := VerifyCodeSignature(localPath)
	return err
}

func verifyThroughWindowsCatalog(memberPath string, fileHandle uintptr) (string, error) {
	// Modern Windows catalogs use SHA-256 (BCRYPT_SHA256_ALGORITHM), while older
	// inbox catalogs may register SHA-1 entries under the default context.
	for _, alg := range []string{"SHA256", ""} {
		if catPath, err := verifyCatalogWithAlgorithm(memberPath, fileHandle, alg); err == nil {
			return catPath, nil
		}
	}
	return "", errors.New("no trusted Windows catalog matched file hash")
}

func verifyCatalogWithAlgorithm(memberPath string, fileHandle uintptr, hashAlg string) (string, error) {
	hCatAdmin, err := acquireCatalogAdminContext(hashAlg)
	if err != nil {
		return "", err
	}
	defer func() {
		_, _, _ = procCryptCATAdminReleaseContext.Call(hCatAdmin, 0)
	}()

	hashBytes, err := calcCatalogFileHash(hCatAdmin, fileHandle)
	if err != nil {
		return "", err
	}
	tagPtr, err := utf16Ptr(strings.ToUpper(hex.EncodeToString(hashBytes)))
	if err != nil {
		return "", err
	}
	memberPtr, err := utf16Ptr(memberPath)
	if err != nil {
		return "", err
	}

	var catContext uintptr
	for iter := 0; iter < cryptCATMaxCatalogs; iter++ {
		next, _, _ := procCryptCATAdminEnumCatalogFromHash.Call(
			hCatAdmin,
			uintptr(unsafe.Pointer(&hashBytes[0])),
			uintptr(len(hashBytes)),
			0,
			uintptr(unsafe.Pointer(&catContext)),
		)
		if next == 0 {
			break
		}
		catContext = next
		var catData catalogInfoStruct
		catData.cbStruct = uint32(unsafe.Sizeof(catData))
		ok, _, _ := procCryptCATCatalogInfoFromContext.Call(catContext, uintptr(unsafe.Pointer(&catData)), 0)
		if ok == 0 {
			continue
		}
		catalogPath := syscall.UTF16ToString(catData.catalogFile[:])
		if catalogPath == "" {
			continue
		}
		catPathPtr, pErr := utf16Ptr(catalogPath)
		if pErr != nil {
			continue
		}
		if winVerifyTrustCatalogMember(catPathPtr, memberPtr, tagPtr, fileHandle, hashBytes, hCatAdmin) == nil {
			_, _, _ = procCryptCATAdminReleaseCatalogContext.Call(hCatAdmin, catContext, 0)
			return catalogPath, nil
		}
	}
	if catContext != 0 {
		_, _, _ = procCryptCATAdminReleaseCatalogContext.Call(hCatAdmin, catContext, 0)
	}
	return "", errors.New("file hash not trusted by any Windows catalog")
}

func acquireCatalogAdminContext(hashAlg string) (uintptr, error) {
	var hCatAdmin uintptr
	if procCryptCATAdminAcquireContext2.Find() == nil {
		var algPtr *uint16
		if hashAlg != "" {
			var err error
			algPtr, err = utf16Ptr(hashAlg)
			if err != nil {
				return 0, err
			}
		}
		ok, _, callErr := procCryptCATAdminAcquireContext2.Call(
			uintptr(unsafe.Pointer(&hCatAdmin)),
			uintptr(unsafe.Pointer(&driverActionVerifyGUID)),
			uintptr(unsafe.Pointer(algPtr)),
			0,
			0,
		)
		if ok != 0 && hCatAdmin != 0 {
			return hCatAdmin, nil
		}
		if hashAlg != "" {
			return 0, fmt.Errorf("CryptCATAdminAcquireContext2(%s): %w", hashAlg, errnoResult(callErr))
		}
	}
	ok, _, callErr := procCryptCATAdminAcquireContext.Call(
		uintptr(unsafe.Pointer(&hCatAdmin)),
		uintptr(unsafe.Pointer(&driverActionVerifyGUID)),
		0,
	)
	if ok == 0 || hCatAdmin == 0 {
		return 0, fmt.Errorf("CryptCATAdminAcquireContext: %w", errnoResult(callErr))
	}
	return hCatAdmin, nil
}

func calcCatalogFileHash(hCatAdmin, fileHandle uintptr) ([]byte, error) {
	var cbHash uint32 = 32
	buf := make([]byte, cbHash)
	calc := func(target []byte, length *uint32) (uintptr, error) {
		if procCryptCATAdminCalcHashFromFileHandle2.Find() == nil {
			r1, _, err := procCryptCATAdminCalcHashFromFileHandle2.Call(
				hCatAdmin,
				fileHandle,
				uintptr(unsafe.Pointer(length)),
				uintptr(unsafe.Pointer(&target[0])),
				0,
			)
			return r1, err
		}
		r1, _, err := procCryptCATAdminCalcHashFromFileHandle.Call(
			fileHandle,
			uintptr(unsafe.Pointer(length)),
			uintptr(unsafe.Pointer(&target[0])),
			0,
		)
		return r1, err
	}

	ok, callErr := calc(buf, &cbHash)
	if ok == 0 && cbHash > uint32(len(buf)) && cbHash <= cryptCATMaxHashBytes {
		buf = make([]byte, cbHash)
		ok, callErr = calc(buf, &cbHash)
	}
	if ok == 0 || cbHash == 0 || cbHash > cryptCATMaxHashBytes {
		return nil, fmt.Errorf("catalog hash calculation failed: %w", errnoResult(callErr))
	}
	return buf[:cbHash], nil
}

func winVerifyTrustCatalogMember(catPathPtr, memberPathPtr, tagPtr *uint16, fileHandle uintptr, hash []byte, hCatAdmin uintptr) error {
	info := winTrustCatalogInfo{
		cbStruct:             uint32(unsafe.Sizeof(winTrustCatalogInfo{})),
		dwCatalogVersion:     0,
		pcwszCatalogFilePath: catPathPtr,
		pcwszMemberTag:       tagPtr,
		pcwszMemberFilePath:  memberPathPtr,
		hMemberFile:          fileHandle,
		pbCalculatedFileHash: &hash[0],
		cbCalculatedFileHash: uint32(len(hash)),
		hCatAdmin:            hCatAdmin,
	}
	data := winTrustCatalogData{
		cbStruct:         uint32(unsafe.Sizeof(winTrustCatalogData{})),
		uiChoice:         wtdUINone,
		revocationChecks: wtdRevokeNone,
		unionChoice:      wtdChoiceCatalog,
		catalog:          &info,
		stateAction:      wtdStateActionVerify,
		provFlags:        wtdCacheOnlyURLRetrieval,
	}
	result, _, _ := procWinVerifyTrust.Call(
		^uintptr(0),
		uintptr(unsafe.Pointer(&winTrustActionGenericVerifyV2)),
		uintptr(unsafe.Pointer(&data)),
	)
	if data.wvtStateData != 0 {
		data.stateAction = wtdStateActionClose
		_, _, _ = procWinVerifyTrust.Call(
			^uintptr(0),
			uintptr(unsafe.Pointer(&winTrustActionGenericVerifyV2)),
			uintptr(unsafe.Pointer(&data)),
		)
	}
	status := int32(uint32(result))
	if status != 0 {
		return fmt.Errorf("catalog trust rejected (hr=0x%08X)", uint32(status))
	}
	return nil
}
