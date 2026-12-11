/*++
STATUS: PLATIN VGT SUPREME

Module Name:
    VgtElamBootScore.c

Abstract:
    Conservative boot-image scoring for VgtElam.sys.

    Classification policy for the minimal Phase-3 driver:
      - The driver carries no signed malware-signature blob yet, therefore it
        must classify every boot image as BdCbClassificationUnknownImage.
        Microsoft requires exactly this behaviour when the signature data is
        missing ("for each boot driver the ELAM driver must return unknown").
      - A known-good allow-list requires the signed HKLM\ELAM\<Vendor> blob,
        which is an explicit later phase; it is not simulated here.
      - Bad images are never reported: reporting requires a verified signature
        blob, and a false KnownBad could block a boot-critical driver.

    Risk scoring is bounded telemetry only. It never changes the classification
    and never blocks a driver; it feeds the single ETW boot-score event.

Environment:
    Kernel mode; all routines run at PASSIVE_LEVEL inside the boot callback.
--*/

#include "VgtElam.h"

static VOID VgtElamAddScore(_In_ LONG Contribution)
{
    LONG newScore;

    if (Contribution <= 0) {
        return;
    }

    newScore = InterlockedExchangeAdd(&g_VgtElamBootStats.Score, Contribution) + Contribution;
    if (newScore > VGT_ELAM_SCORE_MAX) {
        (VOID)InterlockedExchange(&g_VgtElamBootStats.Score, VGT_ELAM_SCORE_MAX);
    }
}

VOID VgtElamResetBootStats(VOID)
{
    RtlZeroMemory(&g_VgtElamBootStats, sizeof(g_VgtElamBootStats));
}

VOID VgtElamScoreImage(_Inout_ PBDCB_IMAGE_INFORMATION ImageInformation)
{
    if (ImageInformation == NULL) {
        return;
    }

    (VOID)InterlockedIncrement(&g_VgtElamBootStats.ImagesEvaluated);
    (VOID)InterlockedIncrement(&g_VgtElamBootStats.UnknownImages);
    VgtElamAddScore(VGT_ELAM_SCORE_UNKNOWN);

    if ((ImageInformation->ImageFlags & BDCB_IMAGEFLAGS_FAILED_CODE_INTEGRITY) != 0) {
        (VOID)InterlockedIncrement(&g_VgtElamBootStats.CodeIntegrityFailures);
        VgtElamAddScore(VGT_ELAM_SCORE_CI_FAILED);
    }

    if (ImageInformation->CertificatePublisher.Buffer == NULL ||
        ImageInformation->CertificatePublisher.Length == 0) {
        (VOID)InterlockedIncrement(&g_VgtElamBootStats.UnsignedImages);
        VgtElamAddScore(VGT_ELAM_SCORE_UNSIGNED);
    }

    if (ImageInformation->ImageHash == NULL || ImageInformation->ImageHashLength == 0) {
        (VOID)InterlockedIncrement(&g_VgtElamBootStats.HashlessImages);
        VgtElamAddScore(VGT_ELAM_SCORE_HASHLESS);
    }

    /*
     * Mandatory honest classification while no signed policy is provisioned.
     * This is the output parameter the PnP manager consumes together with
     * HKLM\SYSTEM\CurrentControlSet\Control\EarlyLaunch\DriverLoadPolicy.
     */
    ImageInformation->Classification = BdCbClassificationUnknownImage;

    DbgPrintEx(DPFLTR_IHVDRIVER_ID,
               DPFLTR_TRACE_LEVEL,
               "VgtElam: image %wZ classified UNKNOWN (ci_failed=%u)\n",
               &ImageInformation->ImageName,
               (ImageInformation->ImageFlags & BDCB_IMAGEFLAGS_FAILED_CODE_INTEGRITY) != 0);
}

VOID VgtElamFlushBootScore(VOID)
{
    NTSTATUS status;

    (VOID)InterlockedExchange(&g_VgtElamBootEvaluationComplete, 1);

    status = VgtElamTelemetryEmitBootScore(&g_VgtElamBootStats);
    if (!NT_SUCCESS(status)) {
        DbgPrintEx(DPFLTR_IHVDRIVER_ID,
                   DPFLTR_ERROR_LEVEL,
                   "VgtElam: boot score telemetry failed 0x%08x\n",
                   status);
    }

    status = VgtElamPersistBootScore(&g_VgtElamBootStats);
    if (!NT_SUCCESS(status)) {
        DbgPrintEx(DPFLTR_IHVDRIVER_ID,
                   DPFLTR_ERROR_LEVEL,
                   "VgtElam: boot score persistence failed 0x%08x\n",
                   status);
    }

    DbgPrintEx(DPFLTR_IHVDRIVER_ID,
               DPFLTR_TRACE_LEVEL,
               "VgtElam: boot score images=%ld unknown=%ld unsigned=%ld hashless=%ld ci_failed=%ld score=%ld\n",
               g_VgtElamBootStats.ImagesEvaluated,
               g_VgtElamBootStats.UnknownImages,
               g_VgtElamBootStats.UnsignedImages,
               g_VgtElamBootStats.HashlessImages,
               g_VgtElamBootStats.CodeIntegrityFailures,
               g_VgtElamBootStats.Score);
}

/*
 * Persist the bounded boot score for the user-mode posture sensor
 * (internal/winapi/drivers_posture_windows.go reads it after boot).
 *
 * The write targets this driver's own service Parameters key in the normal
 * SYSTEM hive, not the discarded HKLM\ELAM configuration hive. Every value is
 * a REG_DWORD; no strings, no pointers and no variable-length data cross the
 * boundary, so a corrupted payload cannot be smuggled into user mode.
 * Failure is non-fatal by design: telemetry must never affect boot.
 */
NTSTATUS VgtElamPersistBootScore(_In_ const VGT_ELAM_BOOT_STATS *Stats)
{
    static const PCWSTR valueNames[7] = {
        L"BootScoreVersion",
        L"BootImagesEvaluated",
        L"BootUnknownImages",
        L"BootUnsignedImages",
        L"BootCodeIntegrityFailures",
        L"BootScore",
        L"BootHashlessImages",
    };
    ULONG values[7];
    ULONG index;
    NTSTATUS status;

    if (Stats == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    values[0] = VGT_ELAM_PROTOCOL_VERSION;
    values[1] = (ULONG)Stats->ImagesEvaluated;
    values[2] = (ULONG)Stats->UnknownImages;
    values[3] = (ULONG)Stats->UnsignedImages;
    values[4] = (ULONG)Stats->CodeIntegrityFailures;
    values[5] = (ULONG)Stats->Score;
    values[6] = (ULONG)Stats->HashlessImages;

    for (index = 0; index < RTL_NUMBER_OF(values); index++) {
        status = RtlWriteRegistryValue(RTL_REGISTRY_ABSOLUTE,
                                       VGT_ELAM_PARAMETERS_KEY,
                                       valueNames[index],
                                       REG_DWORD,
                                       &values[index],
                                       sizeof(ULONG));
        if (!NT_SUCCESS(status)) {
            return status;
        }
    }

    return STATUS_SUCCESS;
}
