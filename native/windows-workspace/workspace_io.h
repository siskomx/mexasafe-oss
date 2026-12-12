#pragma once

#include "workspace_port.h"

#define MX_WORKSPACE_MAX_IO_BYTES (1024u * 1024u)

/* Shared by every open in one workspace. Initialize before publication.
   Keep the workspace alive through all of its file contexts and callbacks. */
typedef struct _MX_WORKSPACE_IO {
    MX_WORKSPACE_PORT *Port;
    UCHAR Session[MX_WORKSPACE_ID_BYTES];
    ULONG TimeoutMs;
    /* High bits of the logical indices, with low bits reserved for streams. */
    LONGLONG RootFileId;
    volatile LONG State;
    volatile LONG Detaching;
} MX_WORKSPACE_IO;

typedef struct _MX_WORKSPACE_FILE {
    MX_WORKSPACE_IO *Workspace;
    PFILE_OBJECT FileObject;
    ULONGLONG Context;
    ACCESS_MASK Access;
    ULONG Mode;
    BOOLEAN IsRoot;
    volatile LONG DirectoryBusy;
    ULONG DirectoryCursor;
    USHORT PatternLength;
    BOOLEAN DirectoryStarted;
    WCHAR Pattern[255];
    USHORT RenameLeafLength;
    WCHAR RenameLeaf[255];
} MX_WORKSPACE_FILE;

typedef struct _MX_WORKSPACE_FILE_STATE {
    ULONG Length;
    ULONG StreamId;
    BOOLEAN DeletePending;
    ULONG NameBytes;
    WCHAR Name[256];
} MX_WORKSPACE_FILE_STATE;

NTSTATUS
MxInitializeWorkspaceIo(
    _Out_ MX_WORKSPACE_IO *Workspace,
    _Inout_ MX_WORKSPACE_PORT *Port,
    _In_reads_(MX_WORKSPACE_ID_BYTES) const UCHAR *Session,
    _In_range_(1, 60000) ULONG TimeoutMs
    );

/* Success reserves workspace I/O through MxFinishWorkspaceCreate. */
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
MxOpenWorkspaceFile(
    _Inout_ MX_WORKSPACE_IO *Workspace,
    _In_ PFLT_CALLBACK_DATA Data,
    _In_ BOOLEAN RootRelative,
    _Out_ PULONGLONG BrokerContext,
    _Out_ PULONG OpenInformation
    );

_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
MxAuthorizeWorkspaceRoot(
    _Inout_ MX_WORKSPACE_IO *Workspace,
    _In_ PFLT_CALLBACK_DATA Data,
    _In_ BOOLEAN HoldForCreate
    );

_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
MxAuthorizeWorkspaceRenameParent(
    _Inout_ MX_WORKSPACE_IO *Workspace,
    _In_ PFLT_CALLBACK_DATA Data,
    _In_reads_bytes_(Length) const WCHAR *Name,
    _In_ ULONG Length,
    _Out_ PBOOLEAN Exists
    );

_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
MxListWorkspaceRoot(
    _In_ const MX_WORKSPACE_FILE *File,
    _In_ PFLT_CALLBACK_DATA Data,
    _Out_writes_bytes_to_(Capacity, *Length) UCHAR *Reply,
    _In_ ULONG Capacity,
    _Out_ ULONG *Length
    );

/* With Published false, abort and fence the workspace. */
_IRQL_requires_max_(APC_LEVEL)
NTSTATUS
MxFinishWorkspaceCreate(
    _Inout_ MX_WORKSPACE_IO *Workspace,
    _In_ ULONGLONG BrokerContext,
    _In_ BOOLEAN Published
    );

VOID
MxFenceWorkspace(_Inout_ MX_WORKSPACE_IO *Workspace);

/* Use the trusted open context and a validated kernel mapping of the I/O
   buffer. The pre-operation callback owns mapping and completion. */
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
MxReadWorkspaceFile(
    _In_ const MX_WORKSPACE_FILE *File,
    _In_ PFLT_CALLBACK_DATA Data,
    _In_ ULONGLONG Offset,
    _Out_writes_bytes_to_opt_(Count, *Transferred) UCHAR *Buffer,
    _In_ ULONG Count,
    _Out_ ULONG *Transferred
    );

/* Offset is explicit, or -1 for an atomic append through the broker. */
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
MxWriteWorkspaceFile(
    _In_ const MX_WORKSPACE_FILE *File,
    _In_ PFLT_CALLBACK_DATA Data,
    _In_ LONGLONG Offset,
    _In_reads_bytes_opt_(Count) const UCHAR *Buffer,
    _In_ ULONG Count,
    _Out_ ULONG *Transferred,
    _Out_ LONGLONG *Position
    );

_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
MxFlushWorkspaceFile(
    _In_ const MX_WORKSPACE_FILE *File,
    _In_ PFLT_CALLBACK_DATA Data
    );

_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
MxInspectWorkspaceFile(
    _In_ const MX_WORKSPACE_FILE *File,
    _In_ PFLT_CALLBACK_DATA Data,
    _Out_ MX_WORKSPACE_FILE_STATE *State
    );

_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
MxResizeWorkspaceFile(
    _In_ const MX_WORKSPACE_FILE *File,
    _In_ PFLT_CALLBACK_DATA Data,
    _In_ ULONG Length
    );

_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
MxRenameWorkspaceFile(
    _In_ const MX_WORKSPACE_FILE *File,
    _In_ PFLT_CALLBACK_DATA Data,
    _In_reads_bytes_(Length) const WCHAR *Name,
    _In_ ULONG Length,
    _In_ BOOLEAN Replace
    );

_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
MxSetWorkspaceDisposition(
    _In_ const MX_WORKSPACE_FILE *File,
    _In_ PFLT_CALLBACK_DATA Data,
    _In_ BOOLEAN Delete
    );

/* Clear a broker-owned open. A failed release fences the workspace. */
_IRQL_requires_max_(APC_LEVEL)
VOID
MxReleaseWorkspaceFile(_In_ const MX_WORKSPACE_FILE *File);
