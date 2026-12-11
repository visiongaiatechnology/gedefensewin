/*++
STATUS: PLATIN VGT SUPREME

Module Name:
    VgtElamTelemetry.c

Abstract:
    Minimal kernel ETW provider for VgtElam.sys boot scoring.

    The provider emits exactly one bounded event per boot, after Windows has
    reported BdCbStatusPrepareForUnload (all boot-start drivers evaluated). No
    event is written per image, so the ELAM performance contract
    (0.5 ms per image, 50 ms for all images) is unaffected.

    Provider GUID: {9D2F6C31-7A44-4E2B-8F16-5C0A73D942E1}
    This GUID is project-owned (VGT-GeDefense-ELAM) and must never be reused for
    another provider. A manifest-based decode can be added later; the event
    payload is a fixed, documented little-endian structure.

    Failure policy: ETW registration failure is non-fatal. The driver loads and
    classifies images regardless; the bounded registry record remains the
    authoritative user-mode path.

Environment:
    Kernel mode, PASSIVE_LEVEL, boot start.
--*/

#include "VgtElam.h"

/* {9D2F6C31-7A44-4E2B-8F16-5C0A73D942E1} */
static const GUID g_VgtElamProviderGuid = {
    0x9d2f6c31,
    0x7a44,
    0x4e2b,
    { 0x8f, 0x16, 0x5c, 0x0a, 0x73, 0xd9, 0x42, 0xe1 }
};

#define VGT_ELAM_EVENT_ID_BOOT_SCORE 1u
#define VGT_ELAM_EVENT_KEYWORD_BOOT 0x1ull

/*
 * Fixed little-endian event payload. Adding fields requires a protocol bump in
 * VgtElam.h and the user-mode decoder.
 */
typedef struct _VGT_ELAM_BOOT_SCORE_EVENT {
    ULONG ProtocolVersion;
    ULONG ImagesEvaluated;
    ULONG UnknownImages;
    ULONG UnsignedImages;
    ULONG CodeIntegrityFailures;
    ULONG HashlessImages;
    ULONG Score;
} VGT_ELAM_BOOT_SCORE_EVENT, *PVGT_ELAM_BOOT_SCORE_EVENT;

static REGHANDLE g_VgtElamTelemetryHandle = 0;
static volatile LONG g_VgtElamTelemetryEnabled = 0;

static VOID VgtElamTelemetryEnableCallback(
    _In_ LPCGUID SourceId,
    _In_ ULONG IsEnabled,
    _In_ UCHAR Level,
    _In_ ULONGLONG MatchAnyKeyword,
    _In_ ULONGLONG MatchAllKeyword,
    _In_opt_ PEVENT_FILTER_DESCRIPTOR FilterData,
    _In_opt_ PVOID CallbackContext)
{
    UNREFERENCED_PARAMETER(SourceId);
    UNREFERENCED_PARAMETER(Level);
    UNREFERENCED_PARAMETER(MatchAnyKeyword);
    UNREFERENCED_PARAMETER(MatchAllKeyword);
    UNREFERENCED_PARAMETER(FilterData);
    UNREFERENCED_PARAMETER(CallbackContext);

    (VOID)InterlockedExchange(&g_VgtElamTelemetryEnabled, (IsEnabled != 0) ? 1 : 0);
}

NTSTATUS VgtElamTelemetryInitialize(VOID)
{
    NTSTATUS status;

    if (g_VgtElamTelemetryHandle != 0) {
        return STATUS_SUCCESS;
    }

    status = EtwRegister(&g_VgtElamProviderGuid,
                         VgtElamTelemetryEnableCallback,
                         NULL,
                         &g_VgtElamTelemetryHandle);
    if (!NT_SUCCESS(status)) {
        g_VgtElamTelemetryHandle = 0;
        return status;
    }

    return STATUS_SUCCESS;
}

VOID VgtElamTelemetryShutdown(VOID)
{
    if (g_VgtElamTelemetryHandle == 0) {
        return;
    }

    (VOID)EtwUnregister(g_VgtElamTelemetryHandle);
    g_VgtElamTelemetryHandle = 0;
    (VOID)InterlockedExchange(&g_VgtElamTelemetryEnabled, 0);
}

NTSTATUS VgtElamTelemetryEmitBootScore(_In_ VGT_ELAM_BOOT_STATS *Stats)
{
    VGT_ELAM_BOOT_SCORE_EVENT payload;
    EVENT_DESCRIPTOR descriptor;
    EVENT_DATA_DESCRIPTOR dataDescriptor;
    NTSTATUS status;

    if (Stats == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    if (g_VgtElamTelemetryHandle == 0 || InterlockedCompareExchange(&g_VgtElamTelemetryEnabled, 1, 1) == 0) {
        return STATUS_SUCCESS;
    }

    RtlZeroMemory(&payload, sizeof(payload));
    payload.ProtocolVersion = VGT_ELAM_PROTOCOL_VERSION;
    payload.ImagesEvaluated = (ULONG)Stats->ImagesEvaluated;
    payload.UnknownImages = (ULONG)Stats->UnknownImages;
    payload.UnsignedImages = (ULONG)Stats->UnsignedImages;
    payload.CodeIntegrityFailures = (ULONG)Stats->CodeIntegrityFailures;
    payload.HashlessImages = (ULONG)Stats->HashlessImages;
    payload.Score = (ULONG)Stats->Score;

    RtlZeroMemory(&descriptor, sizeof(descriptor));
    descriptor.Id = (USHORT)VGT_ELAM_EVENT_ID_BOOT_SCORE;
    descriptor.Version = 0;
    descriptor.Channel = 0;
    descriptor.Level = (UCHAR)TRACE_LEVEL_INFORMATION;
    descriptor.Opcode = 0;
    descriptor.Task = 0;
    descriptor.Keyword = VGT_ELAM_EVENT_KEYWORD_BOOT;

    EventDataDescCreate(&dataDescriptor, &payload, (ULONG)sizeof(payload));

    status = EtwWrite(g_VgtElamTelemetryHandle, &descriptor, NULL, 1, &dataDescriptor);
    if (NT_SUCCESS(status)) {
        (VOID)InterlockedIncrement(&Stats->TelemetryEvents);
    }
    return status;
}
