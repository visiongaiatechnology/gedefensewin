/*++
STATUS: PLATIN VGT SUPREME

Module Name:
    VgtElam.h

Abstract:
    Minimal Early-Launch Anti-Malware (ELAM) driver interface for
    VgtElam.sys. The driver has exactly two responsibilities:

      1. Register one IoRegisterBootDriverCallback and classify boot images
         conservatively (Unknown until a signed policy blob exists).
      2. Accumulate a bounded boot-risk score and emit it once as a single ETW
         event when Windows reports BdCbStatusPrepareForUnload.

    It deliberately has no file, registry-write, network or filter callout
    paths. Registry changes made by an ELAM driver are discarded before boot,
    and Microsoft explicitly recommends ETW for ELAM telemetry.

Environment:
    Kernel mode, boot start, group "Early-Launch", PPL antimalware only.
--*/

#pragma once

#include <ntddk.h>
#include <wdm.h>

#define VGT_ELAM_POOL_TAG 'lEmV' /* "VmEl" */
#define VGT_ELAM_PROTOCOL_VERSION 1u

/* Persistent boot-score location read by the user-mode posture sensor. */
#define VGT_ELAM_PARAMETERS_KEY L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\VgtElam\\Parameters"

/*
 * Conservative classification limits. Every image is classified Unknown until
 * a signed allow-list policy is provisioned; the OS boot policy then decides
 * whether Unknown images may initialize. VgtElam never claims KnownGood.
 */
#define VGT_ELAM_MAX_SIGNATURE_ENTRIES 256
#define VGT_ELAM_MAX_IMAGE_NAME_CHARS 260

/* Bounded boot-risk score contributions (sum clamped to VGT_ELAM_SCORE_MAX). */
#define VGT_ELAM_SCORE_UNSIGNED 40
#define VGT_ELAM_SCORE_HASHLESS 20
#define VGT_ELAM_SCORE_CI_FAILED 60
#define VGT_ELAM_SCORE_UNKNOWN 1
#define VGT_ELAM_SCORE_MAX 1000

/*
 * Boot statistics. Updated with Interlocked* only: the boot callback can be
 * invoked on multiple CPUs while the driver is being initialized.
 */
typedef struct _VGT_ELAM_BOOT_STATS {
    volatile LONG ImagesEvaluated;
    volatile LONG UnknownImages;
    volatile LONG UnsignedImages;
    volatile LONG HashlessImages;
    volatile LONG CodeIntegrityFailures;
    volatile LONG Score;
    volatile LONG TelemetryEvents;
} VGT_ELAM_BOOT_STATS, *PVGT_ELAM_BOOT_STATS;

extern VGT_ELAM_BOOT_STATS g_VgtElamBootStats;
extern PVOID g_VgtElamBootCallbackHandle;
extern volatile LONG g_VgtElamBootEvaluationComplete;

/* VgtElam.c */
DRIVER_INITIALIZE DriverEntry;
DRIVER_UNLOAD VgtElamDriverUnload;

/* VgtElamBootScore.c */
VOID VgtElamResetBootStats(VOID);
VOID VgtElamScoreImage(_Inout_ PBDCB_IMAGE_INFORMATION ImageInformation);
VOID VgtElamFlushBootScore(VOID);
NTSTATUS VgtElamPersistBootScore(_In_ const VGT_ELAM_BOOT_STATS *Stats);

/* VgtElamTelemetry.c */
NTSTATUS VgtElamTelemetryInitialize(VOID);
VOID VgtElamTelemetryShutdown(VOID);
NTSTATUS VgtElamTelemetryEmitBootScore(_In_ VGT_ELAM_BOOT_STATS *Stats);
