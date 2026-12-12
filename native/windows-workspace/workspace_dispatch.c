#include "workspace_dispatch.h"

#define MX_INSTANCE_TAG 'vWxM'
#define MX_OPEN_TAG 'oWxM'
#define MX_CREATE_TAG 'cWxM'

typedef struct _MX_WORKSPACE_CREATE {
    MX_WORKSPACE_IO *Workspace;
    PFILE_OBJECT FileObject;
    ULONGLONG BrokerContext;
    ULONG OpenInformation;
    ACCESS_MASK Access;
    ULONG Mode;
    BOOLEAN IsRoot;
    BOOLEAN RootRelative;
    USHORT RenameLeafLength;
    WCHAR RenameLeaf[255];
} MX_WORKSPACE_CREATE;

static VOID
MxFreeWorkspaceCreate(_Inout_ MX_WORKSPACE_CREATE *Create)
{
    FltReleaseContext(Create->Workspace);
    RtlSecureZeroMemory(Create->RenameLeaf, sizeof(Create->RenameLeaf));
    ExFreePoolWithTag(Create, MX_CREATE_TAG);
}

static VOID
MxCleanupWorkspaceOpen(_In_ PFLT_CONTEXT Context, _In_ FLT_CONTEXT_TYPE ContextType)
{
    MX_WORKSPACE_FILE *file = (MX_WORKSPACE_FILE *)Context;

    UNREFERENCED_PARAMETER(ContextType);
    FltReleaseContext(file->Workspace);
    RtlSecureZeroMemory(file->Pattern, sizeof(file->Pattern));
    RtlSecureZeroMemory(file->RenameLeaf, sizeof(file->RenameLeaf));
}

const FLT_CONTEXT_REGISTRATION MxWorkspaceContexts[] = {
    { FLT_INSTANCE_CONTEXT, 0, NULL, sizeof(MX_WORKSPACE_IO), MX_INSTANCE_TAG },
    { FLT_STREAMHANDLE_CONTEXT, 0, MxCleanupWorkspaceOpen, sizeof(MX_WORKSPACE_FILE), MX_OPEN_TAG },
    { FLT_CONTEXT_END }
};

NTSTATUS
MxPublishWorkspaceInstance(
    PFLT_FILTER Filter,
    PFLT_INSTANCE Instance,
    MX_WORKSPACE_PORT *Port,
    const UCHAR *Session,
    ULONG TimeoutMs
    )
{
    const UCHAR zero[MX_WORKSPACE_ID_BYTES] = {0};
    PFLT_CONTEXT context;
    NTSTATUS status;

    if (TimeoutMs == 0 || TimeoutMs > 60000 ||
        RtlCompareMemory(Session, zero, sizeof(zero)) == sizeof(zero)) {
        return STATUS_INVALID_PARAMETER;
    }
    status = FltAllocateContext(Filter, FLT_INSTANCE_CONTEXT, sizeof(MX_WORKSPACE_IO),
                                NonPagedPoolNx, &context);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    status = MxInitializeWorkspaceIo((MX_WORKSPACE_IO *)context, Port, Session, TimeoutMs);
    if (NT_SUCCESS(status)) {
        status = FltSetInstanceContext(Instance, FLT_SET_CONTEXT_KEEP_IF_EXISTS, context, NULL);
    }
    FltReleaseContext(context);
    return status;
}

static NTSTATUS
MxBindWorkspaceOpen(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ const MX_WORKSPACE_CREATE *Create
    )
{
    PFLT_CONTEXT context;
    MX_WORKSPACE_FILE *file;
    NTSTATUS status;

    status = FltAllocateContext(FltObjects->Filter, FLT_STREAMHANDLE_CONTEXT, sizeof(MX_WORKSPACE_FILE),
                                NonPagedPoolNx, &context);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    file = (MX_WORKSPACE_FILE *)context;
    RtlZeroMemory(file, sizeof(*file));
    FltReferenceContext(Create->Workspace);
    file->Workspace = Create->Workspace;
    file->FileObject = Create->FileObject;
    file->Context = Create->BrokerContext;
    file->Access = Create->Access;
    file->Mode = Create->Mode;
    file->IsRoot = Create->IsRoot;
    file->RenameLeafLength = Create->RenameLeafLength;
    RtlCopyMemory(file->RenameLeaf, Create->RenameLeaf, Create->RenameLeafLength);
    status = FltSetStreamHandleContext(FltObjects->Instance, Create->FileObject,
                                       FLT_SET_CONTEXT_KEEP_IF_EXISTS,
                                       context, NULL);
    FltReleaseContext(context);
    return status;
}

static NTSTATUS
MxVerifyRelatedRoot(
    _In_ const MX_WORKSPACE_CREATE *Create,
    _In_ PFLT_INSTANCE Instance
    )
{
    const PFILE_OBJECT related = Create->FileObject->RelatedFileObject;
    PFLT_CONTEXT context;
    const MX_WORKSPACE_FILE *root;
    NTSTATUS status;

    status = FltGetStreamHandleContext(Instance, related, &context);
    if (!NT_SUCCESS(status)) {
        return STATUS_ACCESS_DENIED;
    }
    root = (const MX_WORKSPACE_FILE *)context;
    status = root->FileObject == related && root->IsRoot &&
             root->RenameLeafLength == 0 && root->Workspace == Create->Workspace
        ? STATUS_SUCCESS : STATUS_ACCESS_DENIED;
    FltReleaseContext(context);
    return status;
}

static NTSTATUS
MxOpenWorkspaceRoot(
    _Inout_ MX_WORKSPACE_CREATE *Create,
    _In_ PFLT_CALLBACK_DATA Data
    )
{
    const BOOLEAN rename = BooleanFlagOn(Data->Iopb->OperationFlags, SL_OPEN_TARGET_DIRECTORY);
    const ULONG options = FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT |
                          FILE_SYNCHRONOUS_IO_ALERT | FILE_SYNCHRONOUS_IO_NONALERT |
                          (rename ? FILE_NON_DIRECTORY_FILE : 0);
    const ULONG prefix = Create->RootRelative ? 0 : sizeof(WCHAR);
    const ACCESS_MASK access = FILE_GENERIC_READ | FILE_TRAVERSE | GENERIC_READ |
                               (rename ? FILE_ADD_FILE : 0);
    const FLT_PARAMETERS *parameters = &Data->Iopb->Parameters;
    PIO_SECURITY_CONTEXT security = parameters->Create.SecurityContext;
    PCUNICODE_STRING path = &Create->FileObject->FileName;
    BOOLEAN exists;
    NTSTATUS status;

    if ((Create->RootRelative && !rename) ||
        FlagOn(Data->Iopb->OperationFlags, SL_OPEN_PAGING_FILE) ||
        parameters->Create.EaLength != 0 || parameters->Create.Options >> 24 != FILE_OPEN ||
        (parameters->Create.Options & 0x00ffffffu & ~options) != 0 ||
        security == NULL || security->AccessState == NULL ||
        security->AccessState->SecurityDescriptor != NULL ||
        (security->DesiredAccess & ~access) != 0) {
        return STATUS_ACCESS_DENIED;
    }
    Create->OpenInformation = FILE_OPENED;
    if (rename) {
        if (path->Buffer == NULL || path->Length <= prefix ||
            path->Length > path->MaximumLength ||
            path->Length - prefix > sizeof(Create->RenameLeaf) ||
            path->Length % sizeof(WCHAR) != 0 ||
            (!Create->RootRelative && path->Buffer[0] != L'\\')) {
            return STATUS_OBJECT_NAME_INVALID;
        }
        Create->RenameLeafLength = (USHORT)(path->Length - prefix);
        RtlCopyMemory(Create->RenameLeaf, path->Buffer + prefix / sizeof(WCHAR),
                      Create->RenameLeafLength);
        status = MxAuthorizeWorkspaceRenameParent(Create->Workspace, Data, Create->RenameLeaf,
                                                  Create->RenameLeafLength, &exists);
        if (status == STATUS_SUCCESS) {
            Create->OpenInformation = exists ? FILE_EXISTS : FILE_DOES_NOT_EXIST;
        }
        return status;
    }
    return MxAuthorizeWorkspaceRoot(Create->Workspace, Data, TRUE);
}

static FLT_PREOP_CALLBACK_STATUS
MxWorkspacePreCreate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Outptr_result_maybenull_ PVOID *CompletionContext
    )
{
    static const WCHAR placeholder[] = MX_WORKSPACE_PLACEHOLDER;
    static const WCHAR root[] = L"\\";
    PFLT_CONTEXT context;
    MX_WORKSPACE_CREATE *create;
    GENERIC_MAPPING mapping = {
        FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS
    };
    BOOLEAN lowerTargetDirectory;
    NTSTATUS status = STATUS_ACCESS_DENIED;
    const ULONG synchronous = FILE_SYNCHRONOUS_IO_ALERT | FILE_SYNCHRONOUS_IO_NONALERT;

    *CompletionContext = NULL;
    if (FltObjects->Instance != Data->Iopb->TargetInstance || FltObjects->FileObject == NULL ||
        FltObjects->FileObject != Data->Iopb->TargetFileObject ||
        KeGetCurrentIrql() != PASSIVE_LEVEL || KeAreAllApcsDisabled()) {
        goto Deny;
    }
    status = FltGetInstanceContext(FltObjects->Instance, &context);
    if (!NT_SUCCESS(status)) {
        goto Deny;
    }
    create = ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*create), MX_CREATE_TAG);
    if (create == NULL) {
        FltReleaseContext(context);
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto Deny;
    }
    create->Workspace = (MX_WORKSPACE_IO *)context;
    create->FileObject = FltObjects->FileObject;
    create->RootRelative = create->FileObject->RelatedFileObject != NULL;
    if (create->RootRelative) {
        status = MxVerifyRelatedRoot(create, FltObjects->Instance);
        if (status != STATUS_SUCCESS) {
            MxFreeWorkspaceCreate(create);
            goto Deny;
        }
    }
    create->IsRoot = FlagOn(Data->Iopb->OperationFlags, SL_OPEN_TARGET_DIRECTORY) ||
                     (!create->RootRelative && create->FileObject->FileName.Length == sizeof(WCHAR) &&
                      create->FileObject->FileName.Buffer != NULL &&
                      create->FileObject->FileName.Buffer[0] == L'\\');
    status = create->IsRoot
        ? MxOpenWorkspaceRoot(create, Data)
        : MxOpenWorkspaceFile(create->Workspace, Data, create->RootRelative, &create->BrokerContext,
                              &create->OpenInformation);
    if (status != STATUS_SUCCESS) {
        MxFreeWorkspaceCreate(create);
        goto Deny;
    }

    /* Record logical open metadata before substituting the empty backing file. */
    create->Access = Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess;
    RtlMapGenericMask(&create->Access, &mapping);
    create->Mode = Data->Iopb->Parameters.Create.Options &
                   (synchronous | FILE_SEQUENTIAL_ONLY | FILE_DELETE_ON_CLOSE);

    lowerTargetDirectory = create->RootRelative && create->RenameLeafLength != 0;
    if (!create->IsRoot || create->RenameLeafLength != 0) {
        const BOOLEAN useRootName = create->IsRoot && !lowerTargetDirectory;
        const WCHAR *lowerName = useRootName ? root : placeholder;
        USHORT lowerLength = useRootName ? sizeof(WCHAR) :
            (USHORT)(sizeof(placeholder) - sizeof(WCHAR));
        if (create->RootRelative) {
            ++lowerName;
            lowerLength -= sizeof(WCHAR);
        }
        status = IoReplaceFileObjectName(create->FileObject, (PWSTR)lowerName, lowerLength);
        if (status != STATUS_SUCCESS) {
            MxFinishWorkspaceCreate(create->Workspace, create->BrokerContext, FALSE);
            MxFreeWorkspaceCreate(create);
            goto Deny;
        }
    }
    if (!lowerTargetDirectory) {
        ClearFlag(Data->Iopb->OperationFlags, SL_OPEN_TARGET_DIRECTORY);
    }
    Data->Iopb->Parameters.Create.Options =
        (FILE_OPEN << 24) |
        (Data->Iopb->Parameters.Create.Options & synchronous) |
        (lowerTargetDirectory ? 0 : (create->IsRoot ? FILE_DIRECTORY_FILE : FILE_NON_DIRECTORY_FILE)) |
        FILE_OPEN_REPARSE_POINT;
    Data->Iopb->Parameters.Create.ShareAccess = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    Data->Iopb->Parameters.Create.FileAttributes = FILE_ATTRIBUTE_NORMAL;
    Data->Iopb->Parameters.Create.AllocationSize.QuadPart = 0;
    FltSetCallbackDataDirty(Data);
    *CompletionContext = create;
    return FLT_PREOP_SUCCESS_WITH_CALLBACK;

Deny:
    Data->IoStatus.Status = status;
    Data->IoStatus.Information = 0;
    return FLT_PREOP_COMPLETE;
}

static NTSTATUS
MxValidateLowerOpen(_In_ PCFLT_RELATED_OBJECTS FltObjects, _In_ BOOLEAN Root)
{
    FILE_STANDARD_INFORMATION standard;
    FILE_ATTRIBUTE_TAG_INFORMATION attributes;
    ULONG returned;
    NTSTATUS status;

    status = FltQueryInformationFile(FltObjects->Instance, FltObjects->FileObject, &standard,
                                    sizeof(standard), FileStandardInformation, &returned);
    if (status != STATUS_SUCCESS) {
        return status;
    }
    if (returned != sizeof(standard) || standard.Directory != Root || standard.DeletePending ||
        (!Root && (standard.NumberOfLinks != 1 || standard.EndOfFile.QuadPart != 0))) {
        return STATUS_ACCESS_DENIED;
    }
    status = FltQueryInformationFile(FltObjects->Instance, FltObjects->FileObject, &attributes,
                                    sizeof(attributes), FileAttributeTagInformation, &returned);
    if (status != STATUS_SUCCESS) {
        return status;
    }
    return (returned != sizeof(attributes) ||
            FlagOn(attributes.FileAttributes, FILE_ATTRIBUTE_REPARSE_POINT))
        ? STATUS_ACCESS_DENIED : STATUS_SUCCESS;
}

static FLT_POSTOP_CALLBACK_STATUS
MxWorkspacePostCreate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PVOID CompletionContext,
    _In_ FLT_POST_OPERATION_FLAGS Flags
    )
{
    MX_WORKSPACE_CREATE *create = (MX_WORKSPACE_CREATE *)CompletionContext;
    NTSTATUS status;

    if (FlagOn(Flags, FLTFL_POST_OPERATION_DRAINING)) {
        MxFenceWorkspace(create->Workspace);
        goto Release;
    }

    status = Data->IoStatus.Status;
    if (NT_SUCCESS(status) && status != STATUS_REPARSE) {
        const BOOLEAN lowerTargetDirectory = create->RootRelative && create->RenameLeafLength != 0;
        const BOOLEAN lowerOpened = Data->IoStatus.Information == FILE_OPENED ||
            (lowerTargetDirectory && Data->IoStatus.Information == FILE_EXISTS);

        status = (lowerOpened &&
                  FltObjects->FileObject == create->FileObject && !KeAreAllApcsDisabled())
            ? MxValidateLowerOpen(FltObjects, create->IsRoot) : STATUS_ACCESS_DENIED;
        if (status == STATUS_SUCCESS) {
            status = MxBindWorkspaceOpen(FltObjects, create);
            if (status == STATUS_SUCCESS) {
                status = MxFinishWorkspaceCreate(create->Workspace, create->BrokerContext, TRUE);
                if (status != STATUS_SUCCESS) {
                    FltDeleteStreamHandleContext(FltObjects->Instance, create->FileObject, NULL);
                }
            }
        }
        if (status == STATUS_SUCCESS) {
            Data->IoStatus.Information = create->OpenInformation;
            goto Release;
        }
        if (FltObjects->FileObject != NULL) {
            FltCancelFileOpen(FltObjects->Instance, FltObjects->FileObject);
        }
    } else if (status == STATUS_REPARSE) {
        status = STATUS_ACCESS_DENIED;
    }
    MxFinishWorkspaceCreate(create->Workspace, create->BrokerContext, FALSE);
    Data->IoStatus.Status = status;
    Data->IoStatus.Information = 0;

Release:
    MxFreeWorkspaceCreate(create);
    return FLT_POSTOP_FINISHED_PROCESSING;
}

static FLT_PREOP_CALLBACK_STATUS
MxWorkspaceDataPreoperation(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Outptr_result_maybenull_ PVOID *CompletionContext
    )
{
    PFLT_CONTEXT context;
    FLT_PREOP_CALLBACK_STATUS completion;

    *CompletionContext = NULL;
    if (FltObjects->FileObject == NULL ||
        !NT_SUCCESS(FltGetStreamHandleContext(FltObjects->Instance, FltObjects->FileObject,
                                              &context))) {
        return MxCompleteWorkspaceIo(Data, NULL);
    }
    completion = MxCompleteWorkspaceIo(Data, (MX_WORKSPACE_FILE *)context);
    FltReleaseContext(context);
    return completion;
}

static FLT_PREOP_CALLBACK_STATUS
MxWorkspaceAcquireSection(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Outptr_result_maybenull_ PVOID *CompletionContext
    )
{
    UNREFERENCED_PARAMETER(FltObjects);

    *CompletionContext = NULL;
    if (Data->Iopb->Parameters.AcquireForSectionSynchronization.SyncType !=
        SyncTypeCreateSection) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    /* The broker exposes no pageable backing for a new section. */
    Data->IoStatus.Status = STATUS_INSUFFICIENT_RESOURCES;
    Data->IoStatus.Information = 0;
    return FLT_PREOP_COMPLETE;
}

static FLT_PREOP_CALLBACK_STATUS
MxWorkspaceCleanupPreoperation(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Outptr_result_maybenull_ PVOID *CompletionContext
    )
{
    PFLT_CONTEXT context;
    PFILE_OBJECT target = Data->Iopb->TargetFileObject;

    *CompletionContext = NULL;
    if (target != NULL && target == FltObjects->FileObject &&
        NT_SUCCESS(FltDeleteStreamHandleContext(FltObjects->Instance, target, &context))) {
        const MX_WORKSPACE_FILE *file = (const MX_WORKSPACE_FILE *)context;

        if (file->FileObject == target && !file->IsRoot) {
            MxReleaseWorkspaceFile(file);
        }
        FltReleaseContext(context);
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

static FLT_PREOP_CALLBACK_STATUS
MxWorkspaceQueryOpen(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Outptr_result_maybenull_ PVOID *CompletionContext
    )
{
    UNREFERENCED_PARAMETER(FltObjects);
    *CompletionContext = NULL;

    /* The fast paths cannot establish a broker open for this request. */
    return (Data->Iopb->MajorFunction == IRP_MJ_QUERY_OPEN)
        ? FLT_PREOP_DISALLOW_FSFILTER_IO : FLT_PREOP_DISALLOW_FASTIO;
}

static FLT_PREOP_CALLBACK_STATUS
MxWorkspaceUnsupportedControl(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Outptr_result_maybenull_ PVOID *CompletionContext
    )
{
    UNREFERENCED_PARAMETER(FltObjects);
    *CompletionContext = NULL;
    if (Data->Iopb->MajorFunction == IRP_MJ_FILE_SYSTEM_CONTROL &&
        (Data->Iopb->MinorFunction == IRP_MN_MOUNT_VOLUME ||
         Data->Iopb->MinorFunction == IRP_MN_VERIFY_VOLUME)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (FLT_IS_FASTIO_OPERATION(Data)) {
        return FLT_PREOP_DISALLOW_FASTIO;
    }
    Data->IoStatus.Status = STATUS_ACCESS_DENIED;
    Data->IoStatus.Information = 0;
    return FLT_PREOP_COMPLETE;
}

const FLT_OPERATION_REGISTRATION MxWorkspaceDataOperations[] = {
    { IRP_MJ_CREATE, 0, MxWorkspacePreCreate, MxWorkspacePostCreate, NULL },
    { IRP_MJ_READ, 0, MxWorkspaceDataPreoperation, NULL, NULL },
    { IRP_MJ_WRITE, 0, MxWorkspaceDataPreoperation, NULL, NULL },
    { IRP_MJ_FLUSH_BUFFERS, 0, MxWorkspaceDataPreoperation, NULL, NULL },
    { IRP_MJ_QUERY_INFORMATION, 0, MxWorkspaceDataPreoperation, NULL, NULL },
    { IRP_MJ_QUERY_OPEN, 0, MxWorkspaceQueryOpen, NULL, NULL },
    { IRP_MJ_NETWORK_QUERY_OPEN, 0, MxWorkspaceQueryOpen, NULL, NULL },
    { IRP_MJ_SET_INFORMATION, 0, MxWorkspaceDataPreoperation, NULL, NULL },
    { IRP_MJ_CLEANUP, 0, MxWorkspaceCleanupPreoperation, NULL, NULL },
    { IRP_MJ_SET_EA, 0, MxWorkspaceUnsupportedControl, NULL, NULL },
    { IRP_MJ_SET_QUOTA, 0, MxWorkspaceUnsupportedControl, NULL, NULL },
    { IRP_MJ_SET_VOLUME_INFORMATION, 0, MxWorkspaceUnsupportedControl, NULL, NULL },
    { IRP_MJ_DIRECTORY_CONTROL, 0, MxWorkspaceDataPreoperation, NULL, NULL },
    { IRP_MJ_FILE_SYSTEM_CONTROL, 0, MxWorkspaceUnsupportedControl, NULL, NULL },
    { IRP_MJ_DEVICE_CONTROL, 0, MxWorkspaceUnsupportedControl, NULL, NULL },
    { IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION, 0, MxWorkspaceAcquireSection, NULL, NULL },
    { IRP_MJ_OPERATION_END }
};
