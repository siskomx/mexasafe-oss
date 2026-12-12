#pragma once

#include <fltKernel.h>

#define MX_WORKSPACE_ID_BYTES 16u
#define MX_WORKSPACE_DATA_BYTES (64u * 1024u)
#define MX_WORKSPACE_REPLY_BYTES (32u + MX_WORKSPACE_DATA_BYTES)
#define MX_WORKSPACE_MAX_BODY_BYTES (16u + MX_WORKSPACE_DATA_BYTES)

typedef struct _MX_WORKSPACE_PORT MX_WORKSPACE_PORT;

typedef struct _MX_WORKSPACE_RESULT {
    NTSTATUS OperationStatus;
    ULONG Length;
    BOOLEAN DeliveryAttempted;
} MX_WORKSPACE_RESULT;

/* BrokerSid comes from protected installation configuration. On partial
   startup, Port retains state for cleanup after unregistering the filter. */
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
MxStartWorkspacePort(
    _In_ PFLT_FILTER Filter,
    _In_ PSID BrokerSid,
    _Outptr_result_maybenull_ MX_WORKSPACE_PORT **Port
    );

/* Stop accepting new registrations before unregistering the filter. */
_IRQL_requires_(PASSIVE_LEVEL)
VOID
MxStopWorkspacePort(_Inout_ MX_WORKSPACE_PORT *Port);

/* Release after filter unregistration has drained disconnect callbacks. */
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
MxFreeWorkspacePort(_Inout_ MX_WORKSPACE_PORT *Port);

/* Returns a borrowed requestor only in its eligible inline context. */
_IRQL_requires_max_(APC_LEVEL)
NTSTATUS
MxGetWorkspaceRequestor(
    _In_ PFLT_CALLBACK_DATA Data,
    _Outptr_ PEPROCESS *Process
    );

/* Call inline on a user IRP. Session and Body must come from trusted
   kernel state and captured kernel buffers. Reply is a kernel buffer.
   On transport failure after an attempted delivery, end the workspace
   or reconcile the original operation before another mutation. */
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
MxExchangeWorkspaceRequest(
    _Inout_ MX_WORKSPACE_PORT *Port,
    _In_ PFLT_CALLBACK_DATA Data,
    _In_reads_(MX_WORKSPACE_ID_BYTES) const UCHAR *Session,
    _In_ UCHAR Operation,
    _In_reads_bytes_opt_(BodyBytes) const UCHAR *Body,
    _In_ ULONG BodyBytes,
    _In_range_(1, 60000) ULONG TimeoutMs,
    _Out_writes_bytes_to_opt_(Capacity, Result->Length) UCHAR *Reply,
    _In_ ULONG Capacity,
    _Out_ MX_WORKSPACE_RESULT *Result
    );

/* Release an exact provider-owned open. This call cannot dispatch app I/O. */
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
MxExchangeWorkspaceCleanup(
    _Inout_ MX_WORKSPACE_PORT *Port,
    _In_reads_(MX_WORKSPACE_ID_BYTES) const UCHAR *Session,
    _In_ ULONGLONG BrokerContext,
    _In_range_(1, 60000) ULONG TimeoutMs
    );
