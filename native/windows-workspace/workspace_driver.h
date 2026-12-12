#pragma once

#include "workspace_dispatch.h"

/* Internal admission for a referenced, provisioned, unexposed volume.
   Success returns a referenced instance for the lifecycle owner. */
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
MxAttachWorkspaceVolume(
    _In_ PFLT_VOLUME Volume,
    _In_reads_(MX_WORKSPACE_ID_BYTES) const UCHAR *Session,
    _In_range_(1, 60000) ULONG TimeoutMs,
    _Outptr_ PFLT_INSTANCE *Instance
    );

_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
MxDetachWorkspaceVolume(
    _In_ PFLT_VOLUME Volume,
    _In_reads_(MX_WORKSPACE_ID_BYTES) const UCHAR *Session
    );
