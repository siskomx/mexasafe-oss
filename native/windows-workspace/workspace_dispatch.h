#pragma once

#include "workspace_preop.h"

#define MX_WORKSPACE_PLACEHOLDER L"\\MexasafeWorkspacePlaceholder"

extern const FLT_CONTEXT_REGISTRATION MxWorkspaceContexts[];
extern const FLT_OPERATION_REGISTRATION MxWorkspaceDataOperations[];

/* Only publish on an instance attached to a dedicated workspace volume.
   The port must outlive the filter's contexts. */
_IRQL_requires_max_(APC_LEVEL)
NTSTATUS
MxPublishWorkspaceInstance(
    _In_ PFLT_FILTER Filter,
    _In_ PFLT_INSTANCE Instance,
    _Inout_ MX_WORKSPACE_PORT *Port,
    _In_reads_(MX_WORKSPACE_ID_BYTES) const UCHAR *Session,
    _In_range_(1, 60000) ULONG TimeoutMs
    );
