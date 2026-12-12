#include "workspace_preop.h"

#define MX_DIRECTORY_TAG 'dWxM'

static PMDL
MxIoBufferMdl(_In_ PFLT_CALLBACK_DATA Data)
{
    switch (Data->Iopb->MajorFunction) {
    case IRP_MJ_READ:
        return Data->Iopb->Parameters.Read.MdlAddress;
    case IRP_MJ_WRITE:
        return Data->Iopb->Parameters.Write.MdlAddress;
    default:
        return Data->Iopb->Parameters.DirectoryControl.QueryDirectory.MdlAddress;
    }
}

static NTSTATUS
MxMapIoBuffer(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ ULONG Count,
    _Outptr_ UCHAR **Buffer
    )
{
    PMDL mdl;
    NTSTATUS status;

    *Buffer = NULL;
    mdl = MxIoBufferMdl(Data);
    if (mdl == NULL) {
        status = FltLockUserBuffer(Data);
        if (!NT_SUCCESS(status)) {
            return status;
        }
        mdl = MxIoBufferMdl(Data);
    }
    if (mdl == NULL || MmGetMdlByteCount(mdl) < Count) {
        return STATUS_INVALID_USER_BUFFER;
    }
    *Buffer = MmGetSystemAddressForMdlSafe(mdl, NormalPagePriority | MdlMappingNoExecute);
    return (*Buffer != NULL) ? STATUS_SUCCESS : STATUS_INSUFFICIENT_RESOURCES;
}

static NTSTATUS
MxTransferWorkspaceIo(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ const MX_WORKSPACE_FILE *File,
    _In_ BOOLEAN Write,
    _Out_ ULONG *Transferred
    )
{
    const FLT_PARAMETERS *parameters = &Data->Iopb->Parameters;
    const BOOLEAN synchronous = BooleanFlagOn(File->FileObject->Flags, FO_SYNCHRONOUS_IO);
    ULONG count = Write ? parameters->Write.Length : parameters->Read.Length;
    LONGLONG offset = Write ? parameters->Write.ByteOffset.QuadPart
                            : parameters->Read.ByteOffset.QuadPart;
    LONGLONG position = 0;
    UCHAR *mapped = NULL;
    NTSTATUS status;

    *Transferred = 0;
    if (Data->Iopb->MinorFunction != IRP_MN_NORMAL) {
        return STATUS_NOT_SUPPORTED;
    }
    if (count > MX_WORKSPACE_MAX_IO_BYTES) {
        return STATUS_INVALID_BUFFER_SIZE;
    }
    if (offset == (LONGLONG)(LONG)FILE_USE_FILE_POINTER_POSITION && synchronous) {
        offset = File->FileObject->CurrentByteOffset.QuadPart;
    }
    if (!(Write && offset == (LONGLONG)(LONG)FILE_WRITE_TO_END_OF_FILE) &&
        (offset < 0 || offset > MAXLONGLONG - count)) {
        return STATUS_INVALID_PARAMETER;
    }

    if (count != 0) {
        status = MxMapIoBuffer(Data, count, &mapped);
        if (!NT_SUCCESS(status)) {
            return status;
        }
    }

    if (Write) {
        status = MxWriteWorkspaceFile(File, Data, offset, mapped, count, Transferred, &position);
    } else {
        status = MxReadWorkspaceFile(File, Data, (ULONGLONG)offset, mapped, count, Transferred);
        position = offset + *Transferred;
    }
    if (synchronous && status == STATUS_SUCCESS && *Transferred != 0) {
        File->FileObject->CurrentByteOffset.QuadPart = position;
    }
    return status;
}

static NTSTATUS
MxCaptureDirectoryPattern(_Inout_ MX_WORKSPACE_FILE *File, _In_opt_ PCUNICODE_STRING Input)
{
    WCHAR pattern[RTL_NUMBER_OF(File->Pattern)];
    UNICODE_STRING source;
    UNICODE_STRING upper;
    NTSTATUS status;

    if (Input == NULL) {
        RtlInitUnicodeString(&source, L"*");
    } else {
        __try {
            if ((ULONG_PTR)Input <= (ULONG_PTR)MmHighestUserAddress) {
                ProbeForRead(Input, sizeof(*Input), TYPE_ALIGNMENT(UNICODE_STRING));
            }
            source = *Input;
            if (source.Length == 0 || source.Length > sizeof(pattern) ||
                source.Length > source.MaximumLength || !source.Buffer ||
                source.Length % sizeof(WCHAR) != 0) {
                return STATUS_INVALID_PARAMETER;
            }
            if ((ULONG_PTR)source.Buffer <= (ULONG_PTR)MmHighestUserAddress) {
                ProbeForRead(source.Buffer, source.Length, TYPE_ALIGNMENT(WCHAR));
            }
            RtlCopyMemory(pattern, source.Buffer, source.Length);
            source.Buffer = pattern;
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            return GetExceptionCode();
        }
    }
    upper.Buffer = File->Pattern;
    upper.MaximumLength = sizeof(File->Pattern);
    upper.Length = 0;
    status = RtlUpcaseUnicodeString(&upper, &source, FALSE);
    RtlSecureZeroMemory(pattern, sizeof(pattern));
    if (NT_SUCCESS(status)) {
        File->PatternLength = upper.Length;
    }
    return status;
}

static NTSTATUS
MxDirectoryEntry(
    _Inout_ MX_WORKSPACE_FILE *File,
    _In_reads_bytes_(ReplyLength) const UCHAR *Reply,
    _In_ ULONG ReplyLength,
    _In_ FILE_INFORMATION_CLASS Information,
    _Out_writes_bytes_to_(Capacity, *Transferred) UCHAR *Buffer,
    _In_ ULONG Capacity,
    _Out_ ULONG *Transferred
    )
{
    union {
        FILE_NAMES_INFORMATION Names;
        FILE_DIRECTORY_INFORMATION Directory;
        FILE_FULL_DIR_INFORMATION Full;
        FILE_BOTH_DIR_INFORMATION Both;
        FILE_ID_FULL_DIR_INFORMATION IdFull;
        FILE_ID_BOTH_DIR_INFORMATION IdBoth;
        UCHAR Bytes[FIELD_OFFSET(FILE_ID_BOTH_DIR_INFORMATION, FileName) + 255u * sizeof(WCHAR)];
    } output;
    WCHAR name[255];
    UNICODE_STRING expression;
    UNICODE_STRING leaf;
    ULONG prefix;
    ULONG offset = 1;
    ULONG entry;
    NTSTATUS status;

    *Transferred = 0;
    switch (Information) {
    case FileNamesInformation:
        prefix = FIELD_OFFSET(FILE_NAMES_INFORMATION, FileName);
        break;
    case FileDirectoryInformation:
        prefix = FIELD_OFFSET(FILE_DIRECTORY_INFORMATION, FileName);
        break;
    case FileFullDirectoryInformation:
        prefix = FIELD_OFFSET(FILE_FULL_DIR_INFORMATION, FileName);
        break;
    case FileBothDirectoryInformation:
        prefix = FIELD_OFFSET(FILE_BOTH_DIR_INFORMATION, FileName);
        break;
    case FileIdFullDirectoryInformation:
        prefix = FIELD_OFFSET(FILE_ID_FULL_DIR_INFORMATION, FileName);
        break;
    case FileIdBothDirectoryInformation:
        prefix = FIELD_OFFSET(FILE_ID_BOTH_DIR_INFORMATION, FileName);
        break;
    default:
        return STATUS_INVALID_INFO_CLASS;
    }
    if (Capacity < prefix) {
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    if (ReplyLength < 1) {
        return STATUS_DATA_ERROR;
    }
    expression.Buffer = File->Pattern;
    expression.Length = File->PatternLength;
    expression.MaximumLength = expression.Length;
    status = File->DirectoryStarted ? STATUS_NO_MORE_FILES : STATUS_NO_SUCH_FILE;
    for (entry = 0; entry < Reply[0]; ++entry) {
        ULONG streamId;
        ULONG length;
        USHORT utf8Bytes;
        ULONG nameBytes;
        ULONG copied;
        BOOLEAN matched;

        if (ReplyLength - offset < sizeof(streamId) + sizeof(length) + sizeof(utf8Bytes)) {
            status = STATUS_DATA_ERROR;
            break;
        }
        RtlCopyMemory(&streamId, Reply + offset, sizeof(streamId));
        offset += sizeof(streamId);
        RtlCopyMemory(&length, Reply + offset, sizeof(length));
        offset += sizeof(length);
        RtlCopyMemory(&utf8Bytes, Reply + offset, sizeof(utf8Bytes));
        offset += sizeof(utf8Bytes);
        if (streamId == 0 || utf8Bytes == 0 || utf8Bytes > ReplyLength - offset) {
            status = STATUS_DATA_ERROR;
            break;
        }
        if (entry >= File->DirectoryCursor) {
            status = RtlUTF8ToUnicodeN(name, sizeof(name), &nameBytes,
                                       (PCCH)(Reply + offset), utf8Bytes);
            if (status != STATUS_SUCCESS) {
                status = STATUS_DATA_ERROR;
                break;
            }
            leaf.Buffer = name;
            leaf.Length = (USHORT)nameBytes;
            leaf.MaximumLength = leaf.Length;
            __try {
                matched = FsRtlIsNameInExpression(&expression, &leaf, TRUE, NULL);
            }
            __except (EXCEPTION_EXECUTE_HANDLER) {
                status = GetExceptionCode();
                break;
            }
            if (matched) {
                RtlZeroMemory(&output, sizeof(output));
                if (Information == FileNamesInformation) {
                    output.Names.FileNameLength = nameBytes;
                } else {
                    output.Directory.EndOfFile.QuadPart = length;
                    output.Directory.AllocationSize.QuadPart = length;
                    output.Directory.FileAttributes = FILE_ATTRIBUTE_NORMAL;
                    output.Directory.FileNameLength = nameBytes;
                }
                if (Information == FileIdFullDirectoryInformation) {
                    output.IdFull.FileId.QuadPart = File->Workspace->RootFileId | streamId;
                } else if (Information == FileIdBothDirectoryInformation) {
                    output.IdBoth.FileId.QuadPart = File->Workspace->RootFileId | streamId;
                }
                copied = min(nameBytes, (Capacity - prefix) & ~((ULONG)sizeof(WCHAR) - 1u));
                RtlCopyMemory(output.Bytes + prefix, name, copied);
                RtlCopyMemory(Buffer, output.Bytes, prefix + copied);
                *Transferred = prefix + copied;
                if (copied == nameBytes) {
                    File->DirectoryCursor = entry + 1;
                    File->DirectoryStarted = TRUE;
                    status = STATUS_SUCCESS;
                } else {
                    status = STATUS_BUFFER_OVERFLOW;
                }
                break;
            }
            status = File->DirectoryStarted ? STATUS_NO_MORE_FILES : STATUS_NO_SUCH_FILE;
        }
        offset += utf8Bytes;
    }
    if (status == STATUS_NO_MORE_FILES || status == STATUS_NO_SUCH_FILE) {
        File->DirectoryCursor = Reply[0];
        File->DirectoryStarted = TRUE;
    }
    RtlSecureZeroMemory(name, sizeof(name));
    RtlSecureZeroMemory(&output, sizeof(output));
    return status;
}

static NTSTATUS
MxQueryWorkspaceDirectory(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _Inout_ MX_WORKSPACE_FILE *File,
    _Out_ ULONG *Transferred
    )
{
    const FLT_PARAMETERS *parameters = &Data->Iopb->Parameters;
    const ULONG capacity = parameters->DirectoryControl.QueryDirectory.Length;
    UCHAR *mapped;
    UCHAR *reply = NULL;
    ULONG length;
    NTSTATUS status;

    *Transferred = 0;
    if (!File->IsRoot || File->RenameLeafLength != 0 ||
        Data->Iopb->MinorFunction != IRP_MN_QUERY_DIRECTORY ||
        (Data->Iopb->OperationFlags & ~(SL_RESTART_SCAN | SL_RETURN_SINGLE_ENTRY)) != 0) {
        return STATUS_NOT_SUPPORTED;
    }
    if (capacity == 0 || capacity > MX_WORKSPACE_MAX_IO_BYTES) {
        return STATUS_INVALID_BUFFER_SIZE;
    }
    if (InterlockedCompareExchange(&File->DirectoryBusy, 1, 0) != 0) {
        return STATUS_DEVICE_BUSY;
    }
    status = MxMapIoBuffer(Data, capacity, &mapped);
    if (status != STATUS_SUCCESS) {
        goto Finish;
    }
    if (File->PatternLength == 0) {
        status = MxCaptureDirectoryPattern(File, parameters->DirectoryControl.QueryDirectory.FileName);
        if (status != STATUS_SUCCESS) {
            goto Finish;
        }
    }
    if (FlagOn(Data->Iopb->OperationFlags, SL_RESTART_SCAN)) {
        File->DirectoryCursor = 0;
        File->DirectoryStarted = FALSE;
    }
    reply = ExAllocatePool2(POOL_FLAG_NON_PAGED, MX_WORKSPACE_DATA_BYTES, MX_DIRECTORY_TAG);
    if (reply == NULL) {
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto Finish;
    }
    status = MxListWorkspaceRoot(File, Data, reply, MX_WORKSPACE_DATA_BYTES, &length);
    if (status == STATUS_SUCCESS) {
        status = MxDirectoryEntry(File, reply, length,
                                  parameters->DirectoryControl.QueryDirectory.FileInformationClass,
                                  mapped, capacity, Transferred);
    }
    RtlSecureZeroMemory(reply, MX_WORKSPACE_DATA_BYTES);
    ExFreePoolWithTag(reply, MX_DIRECTORY_TAG);

Finish:
    InterlockedExchange(&File->DirectoryBusy, 0);
    return status;
}

static VOID
MxWorkspaceStandardInformation(
    _In_ const MX_WORKSPACE_FILE *File,
    _In_ const MX_WORKSPACE_FILE_STATE *State,
    _Out_ PFILE_STANDARD_INFORMATION Standard
    )
{
    RtlZeroMemory(Standard, sizeof(*Standard));
    Standard->AllocationSize.QuadPart = State->Length;
    Standard->EndOfFile.QuadPart = State->Length;
    Standard->NumberOfLinks = 1;
    Standard->DeletePending = State->DeletePending;
    Standard->Directory = File->IsRoot;
}

static NTSTATUS
MxCopyWorkspaceName(
    _In_ const MX_WORKSPACE_FILE_STATE *State,
    _Out_writes_bytes_(FIELD_OFFSET(FILE_NAME_INFORMATION, FileName) + Capacity)
        PFILE_NAME_INFORMATION Name,
    _In_ ULONG Capacity,
    _Out_ ULONG *Copied
    )
{
    *Copied = min(Capacity & ~((ULONG)sizeof(WCHAR) - 1u), State->NameBytes);
    Name->FileNameLength = State->NameBytes;
    RtlCopyMemory(Name->FileName, State->Name, *Copied);
    return (*Copied == State->NameBytes) ? STATUS_SUCCESS : STATUS_BUFFER_OVERFLOW;
}

static NTSTATUS
MxQueryWorkspaceIo(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ const MX_WORKSPACE_FILE *File,
    _Out_ ULONG *Transferred
    )
{
    static const WCHAR dataStream[] = L"::$DATA";
    const FLT_PARAMETERS *parameters = &Data->Iopb->Parameters;
    FILE_INFORMATION_CLASS information = parameters->QueryFileInformation.FileInformationClass;
    ULONG capacity = parameters->QueryFileInformation.Length;
    PVOID buffer = parameters->QueryFileInformation.InfoBuffer;
    ULONG required;
    MX_WORKSPACE_FILE_STATE state;
    ULONG attributes = File->IsRoot ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_NORMAL;
    NTSTATUS status;

    *Transferred = 0;
    switch (information) {
    case FileNameInformation:
    case FileNormalizedNameInformation:
        required = FIELD_OFFSET(FILE_NAME_INFORMATION, FileName);
        break;
    case FileAllInformation:
        required = FIELD_OFFSET(FILE_ALL_INFORMATION, NameInformation.FileName);
        break;
    case FileAccessInformation:
        required = sizeof(FILE_ACCESS_INFORMATION);
        break;
    case FileModeInformation:
        required = sizeof(FILE_MODE_INFORMATION);
        break;
    case FileAlignmentInformation:
        required = sizeof(FILE_ALIGNMENT_INFORMATION);
        break;
    case FileEaInformation:
        required = sizeof(FILE_EA_INFORMATION);
        break;
    case FileStreamInformation:
        required = File->IsRoot ? 0 : FIELD_OFFSET(FILE_STREAM_INFORMATION, StreamName);
        break;
    case FileStandardInformation:
        required = sizeof(FILE_STANDARD_INFORMATION);
        break;
    case FileInternalInformation:
        required = sizeof(FILE_INTERNAL_INFORMATION);
        break;
    case FileBasicInformation:
        required = sizeof(FILE_BASIC_INFORMATION);
        break;
    case FileNetworkOpenInformation:
        required = sizeof(FILE_NETWORK_OPEN_INFORMATION);
        break;
    case FileAttributeTagInformation:
        required = sizeof(FILE_ATTRIBUTE_TAG_INFORMATION);
        break;
    case FilePositionInformation:
        if (File->IsRoot || !FlagOn(File->FileObject->Flags, FO_SYNCHRONOUS_IO)) {
            return STATUS_INVALID_PARAMETER;
        }
        required = sizeof(FILE_POSITION_INFORMATION);
        break;
    default:
        return STATUS_INVALID_INFO_CLASS;
    }
    if (capacity < required) {
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    if (buffer == NULL || !FLT_IS_SYSTEM_BUFFER(Data)) {
        return STATUS_INVALID_USER_BUFFER;
    }
    if (File->IsRoot) {
        status = MxAuthorizeWorkspaceRoot(File->Workspace, Data, FALSE);
        RtlZeroMemory(&state, sizeof(state));
        state.Name[0] = L'\\';
        state.NameBytes = sizeof(WCHAR);
    } else {
        status = MxInspectWorkspaceFile(File, Data, &state);
    }
    if (status == STATUS_SUCCESS) {
        if (information == FileNameInformation || information == FileNormalizedNameInformation) {
            ULONG copied;

            status = MxCopyWorkspaceName(&state, (PFILE_NAME_INFORMATION)buffer,
                                         capacity - required, &copied);
            *Transferred = required + copied;
        } else if (information == FileAllInformation) {
            PFILE_ALL_INFORMATION all = (PFILE_ALL_INFORMATION)buffer;
            ULONG copied;

            RtlZeroMemory(all, required);
            all->BasicInformation.FileAttributes = attributes;
            MxWorkspaceStandardInformation(File, &state, &all->StandardInformation);
            all->InternalInformation.IndexNumber.QuadPart =
                File->Workspace->RootFileId | state.StreamId;
            all->AccessInformation.AccessFlags = File->Access;
            if (!File->IsRoot && FlagOn(File->FileObject->Flags, FO_SYNCHRONOUS_IO)) {
                all->PositionInformation.CurrentByteOffset = File->FileObject->CurrentByteOffset;
            }
            all->ModeInformation.Mode = File->Mode;
            all->AlignmentInformation.AlignmentRequirement = FILE_BYTE_ALIGNMENT;
            status = MxCopyWorkspaceName(&state, &all->NameInformation,
                                         capacity - required, &copied);
            *Transferred = required + copied;
        } else if (information == FileAccessInformation) {
            ((PFILE_ACCESS_INFORMATION)buffer)->AccessFlags = File->Access;
            *Transferred = required;
        } else if (information == FileModeInformation) {
            ((PFILE_MODE_INFORMATION)buffer)->Mode = File->Mode;
            *Transferred = required;
        } else if (information == FileAlignmentInformation) {
            ((PFILE_ALIGNMENT_INFORMATION)buffer)->AlignmentRequirement = FILE_BYTE_ALIGNMENT;
            *Transferred = required;
        } else if (information == FileEaInformation) {
            ((PFILE_EA_INFORMATION)buffer)->EaSize = 0;
            *Transferred = required;
        } else if (information == FileStreamInformation) {
            if (!File->IsRoot) {
                PFILE_STREAM_INFORMATION stream = (PFILE_STREAM_INFORMATION)buffer;
                const ULONG streamNameBytes = (ULONG)(sizeof(dataStream) - sizeof(WCHAR));

                if (capacity - required < streamNameBytes) {
                    status = STATUS_BUFFER_OVERFLOW;
                } else {
                    RtlZeroMemory(stream, required);
                    stream->StreamNameLength = streamNameBytes;
                    stream->StreamSize.QuadPart = state.Length;
                    stream->StreamAllocationSize.QuadPart = state.Length;
                    RtlCopyMemory(stream->StreamName, dataStream, streamNameBytes);
                    *Transferred = required + streamNameBytes;
                }
            }
        } else if (information == FileInternalInformation) {
            PFILE_INTERNAL_INFORMATION internal = (PFILE_INTERNAL_INFORMATION)buffer;

            internal->IndexNumber.QuadPart = File->Workspace->RootFileId | state.StreamId;
            *Transferred = required;
        } else if (information == FileStandardInformation) {
            MxWorkspaceStandardInformation(File, &state, (PFILE_STANDARD_INFORMATION)buffer);
            *Transferred = required;
        } else if (information == FileBasicInformation) {
            PFILE_BASIC_INFORMATION basic = (PFILE_BASIC_INFORMATION)buffer;

            RtlZeroMemory(basic, required);
            basic->FileAttributes = attributes;
            *Transferred = required;
        } else if (information == FileNetworkOpenInformation) {
            PFILE_NETWORK_OPEN_INFORMATION network = (PFILE_NETWORK_OPEN_INFORMATION)buffer;

            RtlZeroMemory(network, required);
            network->AllocationSize.QuadPart = state.Length;
            network->EndOfFile.QuadPart = state.Length;
            network->FileAttributes = attributes;
            *Transferred = required;
        } else if (information == FileAttributeTagInformation) {
            PFILE_ATTRIBUTE_TAG_INFORMATION tag = (PFILE_ATTRIBUTE_TAG_INFORMATION)buffer;

            RtlZeroMemory(tag, required);
            tag->FileAttributes = attributes;
            *Transferred = required;
        } else {
            PFILE_POSITION_INFORMATION position = (PFILE_POSITION_INFORMATION)buffer;

            position->CurrentByteOffset = File->FileObject->CurrentByteOffset;
            *Transferred = required;
        }
    }
    RtlSecureZeroMemory(&state, sizeof(state));
    return status;
}

static NTSTATUS
MxRenameThroughParent(
    _In_ const MX_WORKSPACE_FILE *File,
    _In_ PFLT_CALLBACK_DATA Data,
    _In_ PFILE_OBJECT TargetParent,
    _In_ const FILE_RENAME_INFORMATION *Rename,
    _In_ BOOLEAN Replace
    )
{
    PFLT_CONTEXT context;
    const MX_WORKSPACE_FILE *parent;
    UNICODE_STRING requested;
    UNICODE_STRING approved;
    ULONG units;
    const WCHAR *leaf;
    NTSTATUS status;

    status = FltGetStreamHandleContext(Data->Iopb->TargetInstance, TargetParent, &context);
    if (!NT_SUCCESS(status)) {
        return STATUS_ACCESS_DENIED;
    }
    parent = (const MX_WORKSPACE_FILE *)context;
    status = STATUS_ACCESS_DENIED;
    if (parent->FileObject != TargetParent || !parent->IsRoot ||
        parent->Workspace != File->Workspace || parent->RenameLeafLength == 0) {
        goto Release;
    }
    units = Rename->FileNameLength / sizeof(WCHAR);
    leaf = Rename->FileName + units;
    while (leaf != Rename->FileName && leaf[-1] != L'\\') {
        --leaf;
    }
    requested.Buffer = (PWSTR)leaf;
    requested.Length = (USHORT)((Rename->FileName + units - leaf) * sizeof(WCHAR));
    requested.MaximumLength = requested.Length;
    approved.Buffer = (PWSTR)parent->RenameLeaf;
    approved.Length = parent->RenameLeafLength;
    approved.MaximumLength = approved.Length;
    if (RtlEqualUnicodeString(&requested, &approved, FALSE)) {
        status = MxRenameWorkspaceFile(File, Data, approved.Buffer, approved.Length, Replace);
    }

Release:
    FltReleaseContext(context);
    return status;
}

static NTSTATUS
MxSetWorkspaceIo(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ const MX_WORKSPACE_FILE *File
    )
{
    const FLT_PARAMETERS *parameters = &Data->Iopb->Parameters;
    FILE_INFORMATION_CLASS information = parameters->SetFileInformation.FileInformationClass;
    ULONG length = parameters->SetFileInformation.Length;
    const VOID *buffer = parameters->SetFileInformation.InfoBuffer;

    if (buffer == NULL || !FLT_IS_SYSTEM_BUFFER(Data)) {
        return STATUS_INVALID_USER_BUFFER;
    }
    switch (information) {
    case FileDispositionInformation: {
        const FILE_DISPOSITION_INFORMATION *disposition =
            (const FILE_DISPOSITION_INFORMATION *)buffer;

        if (length < sizeof(*disposition)) {
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        return MxSetWorkspaceDisposition(File, Data, disposition->DeleteFile != FALSE);
    }
    case FileDispositionInformationEx: {
        const FILE_DISPOSITION_INFORMATION_EX *disposition =
            (const FILE_DISPOSITION_INFORMATION_EX *)buffer;

        if (length < sizeof(*disposition)) {
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        if ((disposition->Flags & ~FILE_DISPOSITION_DELETE) != 0) {
            return STATUS_NOT_SUPPORTED;
        }
        return MxSetWorkspaceDisposition(File, Data,
                                         BooleanFlagOn(disposition->Flags, FILE_DISPOSITION_DELETE));
    }
    case FileEndOfFileInformation: {
        const FILE_END_OF_FILE_INFORMATION *end = (const FILE_END_OF_FILE_INFORMATION *)buffer;

        if (length < sizeof(*end)) {
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        if (parameters->SetFileInformation.AdvanceOnly || end->EndOfFile.QuadPart < 0 ||
            end->EndOfFile.QuadPart > MAXULONG) {
            return STATUS_INVALID_PARAMETER;
        }
        return MxResizeWorkspaceFile(File, Data, (ULONG)end->EndOfFile.QuadPart);
    }
    case FileRenameInformation:
    case FileRenameInformationEx: {
        const FILE_RENAME_INFORMATION *rename = (const FILE_RENAME_INFORMATION *)buffer;
        const ULONG prefixBytes = FIELD_OFFSET(FILE_RENAME_INFORMATION, FileName);
        PFILE_OBJECT parent = parameters->SetFileInformation.ParentOfTarget;
        BOOLEAN replace;

        if (length < prefixBytes || rename->FileNameLength > length - prefixBytes) {
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        if (File->IsRoot || rename->FileNameLength == 0 ||
            rename->FileNameLength > MAXUSHORT ||
            rename->FileNameLength % sizeof(WCHAR) != 0) {
            return STATUS_INVALID_PARAMETER;
        }
        if (information == FileRenameInformationEx) {
            if ((rename->Flags & ~FILE_RENAME_REPLACE_IF_EXISTS) != 0) {
                return STATUS_NOT_SUPPORTED;
            }
            replace = BooleanFlagOn(rename->Flags, FILE_RENAME_REPLACE_IF_EXISTS);
        } else {
            replace = rename->ReplaceIfExists != FALSE;
        }
        if (parent != NULL) {
            return MxRenameThroughParent(File, Data, parent, rename, replace);
        }
        if (rename->RootDirectory != NULL) {
            return STATUS_NOT_SUPPORTED;
        }
        return MxRenameWorkspaceFile(File, Data, rename->FileName, rename->FileNameLength, replace);
    }
    case FilePositionInformation: {
        const FILE_POSITION_INFORMATION *position = (const FILE_POSITION_INFORMATION *)buffer;
        MX_WORKSPACE_FILE_STATE state;
        NTSTATUS status;

        if (length < sizeof(*position)) {
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        if (!FlagOn(File->FileObject->Flags, FO_SYNCHRONOUS_IO) ||
            position->CurrentByteOffset.QuadPart < 0) {
            return STATUS_INVALID_PARAMETER;
        }
        status = MxInspectWorkspaceFile(File, Data, &state);
        RtlSecureZeroMemory(&state, sizeof(state));
        if (status == STATUS_SUCCESS) {
            File->FileObject->CurrentByteOffset = position->CurrentByteOffset;
        }
        return status;
    }
    default:
        return STATUS_INVALID_INFO_CLASS;
    }
}

FLT_PREOP_CALLBACK_STATUS
MxCompleteWorkspaceIo(PFLT_CALLBACK_DATA Data, MX_WORKSPACE_FILE *File)
{
    UCHAR operation = Data->Iopb->MajorFunction;
    ULONG transferred = 0;
    PEPROCESS requestor;
    NTSTATUS status = STATUS_ACCESS_DENIED;

    if (FLT_IS_FASTIO_OPERATION(Data) &&
        (operation == IRP_MJ_READ || operation == IRP_MJ_WRITE ||
         operation == IRP_MJ_QUERY_INFORMATION)) {
        return FLT_PREOP_DISALLOW_FASTIO;
    }
    if (File != NULL && File->FileObject == Data->Iopb->TargetFileObject) {
        status = MxGetWorkspaceRequestor(Data, &requestor);
    }
    if (status == STATUS_SUCCESS) {
        switch (operation) {
        case IRP_MJ_READ:
        case IRP_MJ_WRITE:
            status = MxTransferWorkspaceIo(Data, File, operation == IRP_MJ_WRITE, &transferred);
            break;
        case IRP_MJ_FLUSH_BUFFERS:
            status = MxFlushWorkspaceFile(File, Data);
            break;
        case IRP_MJ_QUERY_INFORMATION:
            status = MxQueryWorkspaceIo(Data, File, &transferred);
            break;
        case IRP_MJ_SET_INFORMATION:
            status = MxSetWorkspaceIo(Data, File);
            break;
        case IRP_MJ_DIRECTORY_CONTROL:
            status = MxQueryWorkspaceDirectory(Data, File, &transferred);
            break;
        default:
            status = STATUS_INVALID_DEVICE_REQUEST;
            break;
        }
    }
    Data->IoStatus.Status = status;
    Data->IoStatus.Information = transferred;
    return FLT_PREOP_COMPLETE;
}
