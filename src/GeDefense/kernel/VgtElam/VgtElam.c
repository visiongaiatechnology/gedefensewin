/*++
STATUS: PLATIN VGT SUPREME

Module Name:
    VgtElam.c

Abstract:
    DriverEntry / unload and boot-driver callback dispatch for VgtElam.sys.

    Safety invariants (the driver must never cause a boot bug check):
      - The boot callback returns VOID; it cannot veto a driver load.
      - No allocation, no blocking wait, no file/network I/O in the callback.
      - All failure paths are print-only; DriverEntry fails only if the boot
        callback cannot be registered at all (then Windows boots without ELAM,
        which is the documented fail-open behaviour for a missing AM driver).
      - Callbacks are unregistered exclusively in DriverUnload, never from
        inside the callback (Microsoft requirement).

Environment:
    Kernel mode, boot start, group "Early-Launch".
--*/

#include "VgtElam.h"

VGT_ELAM_BOOT_STATS g_VgtElamBootStats;
PVOID g_VgtElamBootCallbackHandle = NULL;
volatile LONG g_VgtElamBootEvaluationComplete = 0;

#ifdef ALLOC_PRAGMA
#pragma alloc_text(INIT, DriverEntry)
#pragma alloc_text(PAGE, VgtElamDriverUnload)
#endif

static VOID VgtElamBootDriverCallback(
    _In_opt_ PVOID CallbackContext,
    _In_ BDCB_CALLBACK_TYPE Classification,
    _Inout_ PBDCB_IMAGE_INFORMATION ImageInformation)
{
    PBDCB_STATUS_UPDATE_CONTEXT statusUpdate;

    UNREFERENCED_PARAMETER(CallbackContext);

    /*
     * The callback runs on the boot path. Every pointer Windows passes is
     * validated before use; an unexpected shape is ignored instead of being
     * dereferenced.
     */
    if (ImageInformation == NULL) {
        return;
    }

    switch (Classification) {
    case BdCbInitializeImage:
        VgtElamScoreImage(ImageInformation);
        break;

    case BdCbStatusUpdate:
        statusUpdate = (PBDCB_STATUS_UPDATE_CONTEXT)ImageInformation;
        switch (statusUpdate->StatusType) {
        case BdCbStatusPrepareForDependencyLoad:
            DbgPrintEx(DPFLTR_IHVDRIVER_ID,
                       DPFLTR_TRACE_LEVEL,
                       "VgtElam: boot driver dependencies are being initialized\n");
            break;

        case BdCbStatusPrepareForDriverLoad:
            DbgPrintEx(DPFLTR_IHVDRIVER_ID,
                       DPFLTR_TRACE_LEVEL,
                       "VgtElam: boot start drivers are about to be initialized\n");
            break;

        case BdCbStatusPrepareForUnload:
            /*
             * All boot-start drivers have been evaluated. Emit the one bounded
             * telemetry event and persist the score for the user-mode posture
             * sensor. This is the only side effect of the driver.
             */
            DbgPrintEx(DPFLTR_IHVDRIVER_ID,
                       DPFLTR_TRACE_LEVEL,
                       "VgtElam: boot evaluation complete, flushing score\n");
            VgtElamFlushBootScore();
            break;

        default:
            break;
        }
        break;

    default:
        /* Unknown future callback types are ignored, never guessed. */
        break;
    }
}

NTSTATUS DriverEntry(
    _In_ PDRIVER_OBJECT DriverObject,
    _In_ PUNICODE_STRING RegistryPath)
{
    NTSTATUS status;

    UNREFERENCED_PARAMETER(RegistryPath);

    if (DriverObject == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    DriverObject->DriverUnload = VgtElamDriverUnload;
    VgtElamResetBootStats();

    /*
     * ETW registration is optional telemetry. A failure leaves the bounded
     * registry record as the only report and must not block boot.
     */
    status = VgtElamTelemetryInitialize();
    if (!NT_SUCCESS(status)) {
        DbgPrintEx(DPFLTR_IHVDRIVER_ID,
                   DPFLTR_WARNING_LEVEL,
                   "VgtElam: ETW provider unavailable 0x%08x (continuing)\n",
                   status);
    }

    g_VgtElamBootCallbackHandle = IoRegisterBootDriverCallback(
        VgtElamBootDriverCallback,
        NULL);
    if (g_VgtElamBootCallbackHandle == NULL) {
        DbgPrintEx(DPFLTR_IHVDRIVER_ID,
                   DPFLTR_ERROR_LEVEL,
                   "VgtElam: IoRegisterBootDriverCallback failed\n");
        VgtElamTelemetryShutdown();
        return STATUS_UNSUCCESSFUL;
    }

    DbgPrintEx(DPFLTR_IHVDRIVER_ID,
               DPFLTR_TRACE_LEVEL,
               "VgtElam: initialized (protocol %u)\n",
               VGT_ELAM_PROTOCOL_VERSION);

    return STATUS_SUCCESS;
}

VOID VgtElamDriverUnload(_In_ PDRIVER_OBJECT DriverObject)
{
    UNREFERENCED_PARAMETER(DriverObject);

    PAGED_CODE();

    if (g_VgtElamBootCallbackHandle != NULL) {
        IoUnregisterBootDriverCallback(g_VgtElamBootCallbackHandle);
        g_VgtElamBootCallbackHandle = NULL;
    }

    VgtElamTelemetryShutdown();

    DbgPrintEx(DPFLTR_IHVDRIVER_ID,
               DPFLTR_TRACE_LEVEL,
               "VgtElam: unloaded\n");
}
