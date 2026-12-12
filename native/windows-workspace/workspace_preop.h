#pragma once

#include "workspace_io.h"

/* Invoke for a read, write, or flush already classified as protected.
   Hold the referenced stream-handle context for the duration of this
   call. A missing context denies the I/O. */
_IRQL_requires_max_(APC_LEVEL)
FLT_PREOP_CALLBACK_STATUS
MxCompleteWorkspaceIo(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _Inout_opt_ MX_WORKSPACE_FILE *File
    );
