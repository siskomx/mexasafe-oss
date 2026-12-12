//! Disposable PDFium annotation, form fill, and protected write-back fixture.

#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    native::run()
}

#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    eprintln!("This fixture requires the installed Mexasafe broker and PDFium on Windows.");
    std::process::ExitCode::FAILURE
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod native {
    use std::{
        ffi::{CStr, OsStr, c_int, c_ulong, c_void},
        fs::File,
        io::{Read, Seek, SeekFrom, Write},
        os::windows::ffi::OsStrExt,
        path::{Component, Path, Prefix},
        process::ExitCode,
        ptr::null_mut,
        slice,
        time::{Duration, Instant},
    };

    use vault_protocol::{
        ProfileId, SessionId, VersionId,
        broker::Mode,
        document::{Handoff, edit_buffer::EditBuffer, transfer::Error as TransferError},
        windows::{Client, DocumentReadHandle, local_document::LocalDocument},
    };
    use windows_sys::Win32::{
        Foundation::{FreeLibrary, HMODULE},
        System::LibraryLoader::{
            GetProcAddress, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32,
            LoadLibraryExW,
        },
        UI::WindowsAndMessaging::{
            IDOK, MB_ICONERROR, MB_ICONINFORMATION, MB_OK, MB_OKCANCEL, MessageBoxW,
        },
    };
    use zeroize::Zeroizing;

    const LIMIT: u32 = 8 * 1024 * 1024;
    const SUBJECT: &str = "Mexasafe PDF annotation fixture";
    const NOTE: &str = "Protected PDF annotation saved through Mexasafe";
    const FIELD: &str = "FixtureValue";
    const FIELD_VALUE: &str = "Saved in the protected vault";
    const FPDF_ANNOT_TEXT: c_int = 1;
    const FPDF_ANNOT_WIDGET: c_int = 20;
    const FPDF_FORMFIELD_TEXTFIELD: c_int = 6;
    const FPDF_NO_INCREMENTAL: c_ulong = 2;

    type Handle = *mut c_void;
    type CloseHandle = unsafe extern "system" fn(Handle);
    type UnusedCallback = Option<unsafe extern "C" fn()>;

    #[repr(C)]
    struct FileAccess {
        length: c_ulong,
        read_block: unsafe extern "C" fn(*mut c_void, c_ulong, *mut u8, c_ulong) -> c_int,
        context: *mut c_void,
    }

    #[repr(C)]
    struct FileWrite {
        version: c_int,
        write_block: unsafe extern "C" fn(*mut FileWrite, *const c_void, c_ulong) -> c_int,
    }

    #[repr(C)]
    struct Output {
        callbacks: FileWrite,
        bytes: EditBuffer,
        failed: bool,
    }

    #[repr(C)]
    struct Rectangle {
        left: f32,
        top: f32,
        right: f32,
        bottom: f32,
    }

    /// Version 1 of FPDF_FORMFILLINFO. The fixture uses PDFium without XFA.
    /// Unused slots are null function pointers.
    #[repr(C)]
    struct FormInfo {
        version: c_int,
        release: UnusedCallback,
        invalidate: extern "C" fn(*mut FormInfo, Handle, f64, f64, f64, f64),
        output_selected_rect: UnusedCallback,
        set_cursor: extern "C" fn(*mut FormInfo, c_int),
        set_timer: extern "C" fn(*mut FormInfo, c_int, Option<extern "C" fn(c_int)>) -> c_int,
        kill_timer: extern "C" fn(*mut FormInfo, c_int),
        get_local_time: UnusedCallback,
        on_change: UnusedCallback,
        get_page: unsafe extern "C" fn(*mut FormInfo, Handle, c_int) -> Handle,
        get_current_page: UnusedCallback,
        get_rotation: extern "C" fn(*mut FormInfo, Handle) -> c_int,
        execute_named_action: UnusedCallback,
        set_text_field_focus: UnusedCallback,
        do_uri_action: UnusedCallback,
        do_goto_action: UnusedCallback,
        js_platform: *mut c_void,
    }

    #[repr(C)]
    struct FormHost {
        info: FormInfo,
        document: Handle,
        page: Handle,
    }

    macro_rules! pdfium_bindings {
        ($($field:ident: $signature:ty = $symbol:literal),+ $(,)?) => {
            struct Pdfium {
                $($field: $signature,)+
                _module: Module,
            }

            impl Pdfium {
                fn load(path: &Path) -> Result<Self, &'static str> {
                    let module = Module::load(path)?;
                    $(
                        let address = module.address($symbol)?;
                        // SAFETY: These signatures match the documented Windows PDFium
                        // exports. The administrator pins the selected DLL build in the
                        // broker and includes it in required-at-open modules.
                        let $field = unsafe {
                            std::mem::transmute::<unsafe extern "system" fn() -> isize, $signature>(address)
                        };
                    )+
                    Ok(Self { $($field,)+ _module: module })
                }
            }
        };
    }

    pdfium_bindings! {
        init: unsafe extern "system" fn() = c"FPDF_InitLibrary",
        destroy: unsafe extern "system" fn() = c"FPDF_DestroyLibrary",
        load: unsafe extern "system" fn(*mut FileAccess, *const u8) -> Handle = c"FPDF_LoadCustomDocument",
        close_document: CloseHandle = c"FPDF_CloseDocument",
        meta_text: unsafe extern "system" fn(Handle, *const u8, *mut c_void, c_ulong) -> c_ulong = c"FPDF_GetMetaText",
        page_count: unsafe extern "system" fn(Handle) -> c_int = c"FPDF_GetPageCount",
        load_page: unsafe extern "system" fn(Handle, c_int) -> Handle = c"FPDF_LoadPage",
        close_page: CloseHandle = c"FPDF_ClosePage",
        annot_count: unsafe extern "system" fn(Handle) -> c_int = c"FPDFPage_GetAnnotCount",
        get_annot: unsafe extern "system" fn(Handle, c_int) -> Handle = c"FPDFPage_GetAnnot",
        create_annot: unsafe extern "system" fn(Handle, c_int) -> Handle = c"FPDFPage_CreateAnnot",
        close_annot: CloseHandle = c"FPDFPage_CloseAnnot",
        annot_type: unsafe extern "system" fn(Handle) -> c_int = c"FPDFAnnot_GetSubtype",
        annot_text: unsafe extern "system" fn(Handle, *const u8, *mut u16, c_ulong) -> c_ulong = c"FPDFAnnot_GetStringValue",
        set_rect: unsafe extern "system" fn(Handle, *const Rectangle) -> c_int = c"FPDFAnnot_SetRect",
        set_text: unsafe extern "system" fn(Handle, *const u8, *const u16) -> c_int = c"FPDFAnnot_SetStringValue",
        save: unsafe extern "system" fn(Handle, *mut FileWrite, c_ulong) -> c_int = c"FPDF_SaveAsCopy",
        init_form: unsafe extern "system" fn(Handle, *mut FormInfo) -> Handle = c"FPDFDOC_InitFormFillEnvironment",
        exit_form: CloseHandle = c"FPDFDOC_ExitFormFillEnvironment",
        after_load_page: unsafe extern "system" fn(Handle, Handle) = c"FORM_OnAfterLoadPage",
        before_close_page: unsafe extern "system" fn(Handle, Handle) = c"FORM_OnBeforeClosePage",
        field_type: unsafe extern "system" fn(Handle, Handle) -> c_int = c"FPDFAnnot_GetFormFieldType",
        field_name: unsafe extern "system" fn(Handle, Handle, *mut u16, c_ulong) -> c_ulong = c"FPDFAnnot_GetFormFieldName",
        field_value: unsafe extern "system" fn(Handle, Handle, *mut u16, c_ulong) -> c_ulong = c"FPDFAnnot_GetFormFieldValue",
        focus_field: unsafe extern "system" fn(Handle, Handle) -> c_int = c"FORM_SetFocusedAnnot",
        replace_selection: unsafe extern "system" fn(Handle, Handle, *const u16) = c"FORM_ReplaceSelection",
        commit_field: unsafe extern "system" fn(Handle) -> c_int = c"FORM_ForceToKillFocus",
    }

    struct Module(HMODULE);

    impl Module {
        fn load(path: &Path) -> Result<Self, &'static str> {
            if !path.is_absolute()
                || !matches!(
                    path.components().next(),
                    Some(Component::Prefix(prefix))
                        if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
                )
            {
                return Err("Configure an absolute local path for the pinned PDFium DLL.");
            }
            let mut wide: Vec<_> = path.as_os_str().encode_wide().collect();
            if wide.contains(&0) {
                return Err("The PDFium DLL path is invalid.");
            }
            wide.push(0);
            // SAFETY: supply a terminated absolute path and limit dependency
            // search to the installation directory and System32.
            let module = unsafe {
                LoadLibraryExW(
                    wide.as_ptr(),
                    null_mut(),
                    LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
                )
            };
            if module.is_null() {
                return Err("The pinned PDFium DLL could not be loaded.");
            }
            Ok(Self(module))
        }

        fn address(
            &self,
            name: &CStr,
        ) -> Result<unsafe extern "system" fn() -> isize, &'static str> {
            // SAFETY: the module is live and the export name is terminated.
            unsafe { GetProcAddress(self.0, name.as_ptr().cast()) }
                .ok_or("The pinned PDFium build lacks a required export.")
        }
    }

    impl Drop for Module {
        fn drop(&mut self) {
            // SAFETY: this guard owns one reference to the loaded module.
            unsafe { FreeLibrary(self.0) };
        }
    }

    struct Library<'a>(&'a Pdfium);

    impl Drop for Library<'_> {
        fn drop(&mut self) {
            // SAFETY: balances initialization after every handle is closed.
            unsafe { (self.0.destroy)() };
        }
    }

    struct Object {
        handle: Handle,
        close: CloseHandle,
    }

    impl Object {
        fn new(handle: Handle, close: CloseHandle) -> Result<Self, &'static str> {
            if handle.is_null() {
                return Err("PDFium could not open or create the expected PDF object.");
            }
            Ok(Self { handle, close })
        }
    }

    impl Drop for Object {
        fn drop(&mut self) {
            // SAFETY: the paired close function owns this nonnull handle.
            unsafe { (self.close)(self.handle) };
        }
    }

    struct FormPage<'a> {
        api: &'a Pdfium,
        page: &'a Object,
        form: Object,
        _host: Box<FormHost>,
        _document: &'a Object,
    }

    impl<'a> FormPage<'a> {
        fn new(
            api: &'a Pdfium,
            document: &'a Object,
            page: &'a Object,
        ) -> Result<Self, &'static str> {
            let mut host = Box::new(FormHost {
                info: FormInfo {
                    version: 1,
                    release: None,
                    invalidate,
                    output_selected_rect: None,
                    set_cursor: ignore_cursor_or_timer,
                    set_timer: decline_timer,
                    kill_timer: ignore_cursor_or_timer,
                    get_local_time: None,
                    on_change: None,
                    get_page,
                    get_current_page: None,
                    get_rotation: fixture_rotation,
                    execute_named_action: None,
                    set_text_field_focus: None,
                    do_uri_action: None,
                    do_goto_action: None,
                    js_platform: null_mut(),
                },
                document: document.handle,
                page: page.handle,
            });
            let info = std::ptr::from_mut(host.as_mut()).cast::<FormInfo>();
            // SAFETY: the v1 callback storage stays alive through exit_form.
            let form = Object::new(
                unsafe { (api.init_form)(document.handle, info) },
                api.exit_form,
            )?;
            // SAFETY: the form and page are live and belong to the same document.
            unsafe { (api.after_load_page)(page.handle, form.handle) };
            Ok(Self {
                api,
                page,
                form,
                _host: host,
                _document: document,
            })
        }

        fn verify_widget(&self, widget: &Object) -> bool {
            // SAFETY: all handles come from the same live PDF document.
            unsafe {
                (self.api.annot_type)(widget.handle) == FPDF_ANNOT_WIDGET
                    && (self.api.field_type)(self.form.handle, widget.handle)
                        == FPDF_FORMFIELD_TEXTFIELD
                    && text_equals(FIELD, |buffer, size| {
                        (self.api.field_name)(self.form.handle, widget.handle, buffer, size)
                    })
            }
        }

        fn has_value(&self, widget: &Object, expected: &str) -> bool {
            text_equals(expected, |buffer, size| {
                // SAFETY: the widget and form are live and the buffer is writable.
                unsafe { (self.api.field_value)(self.form.handle, widget.handle, buffer, size) }
            })
        }

        fn fill(&self, widget: &Object) -> Result<(), &'static str> {
            let value = terminated_wide(FIELD_VALUE);
            // SAFETY: the form, its page, and the widget are live. PDFium
            // consumes the terminated input during the synchronous callback.
            unsafe {
                if (self.api.focus_field)(self.form.handle, widget.handle) == 0 {
                    return Err("PDFium could not focus the fixture text field.");
                }
                (self.api.replace_selection)(self.form.handle, self.page.handle, value.as_ptr());
                if (self.api.commit_field)(self.form.handle) == 0 {
                    return Err("PDFium could not commit the fixture text field.");
                }
            }
            if !self.has_value(widget, FIELD_VALUE) {
                return Err("The fixture field does not contain the expected filled value.");
            }
            Ok(())
        }
    }

    impl Drop for FormPage<'_> {
        fn drop(&mut self) {
            // SAFETY: the page and form still live. The form is dropped next,
            // before the callback storage or either borrowed document handle.
            unsafe { (self.api.before_close_page)(self.page.handle, self.form.handle) };
        }
    }

    unsafe extern "C" fn get_page(info: *mut FormInfo, document: Handle, index: c_int) -> Handle {
        // SAFETY: info is the initial field in the fixture's live FormHost.
        let Some(host) = (unsafe { info.cast::<FormHost>().as_ref() }) else {
            return null_mut();
        };
        if index == 0 && document == host.document {
            host.page
        } else {
            null_mut()
        }
    }

    extern "C" fn invalidate(_: *mut FormInfo, _: Handle, _: f64, _: f64, _: f64, _: f64) {}

    extern "C" fn ignore_cursor_or_timer(_: *mut FormInfo, _: c_int) {}

    extern "C" fn decline_timer(
        _: *mut FormInfo,
        _: c_int,
        _: Option<extern "C" fn(c_int)>,
    ) -> c_int {
        0
    }

    extern "C" fn fixture_rotation(_: *mut FormInfo, _: Handle) -> c_int {
        0
    }

    struct Input {
        file: File,
        length: u32,
    }

    unsafe extern "C" fn read_block(
        context: *mut c_void,
        offset: c_ulong,
        output: *mut u8,
        count: c_ulong,
    ) -> c_int {
        // SAFETY: PDFium calls synchronously while its document owns a
        // borrow of the input context.
        let Some(input) = (unsafe { context.cast::<Input>().as_mut() }) else {
            return 0;
        };
        if count == 0 {
            return 1;
        }
        if output.is_null()
            || offset
                .checked_add(count)
                .is_none_or(|end| end > input.length)
        {
            return 0;
        }
        // SAFETY: PDFium writes into a buffer of count bytes via the
        // callback. Initialize it before passing a byte slice to Rust I/O.
        let output = unsafe {
            output.write_bytes(0, count as usize);
            slice::from_raw_parts_mut(output, count as usize)
        };
        c_int::from(
            input
                .file
                .seek(SeekFrom::Start(u64::from(offset)))
                .and_then(|_| input.file.read_exact(output))
                .is_ok(),
        )
    }

    unsafe extern "C" fn write_block(
        interface: *mut FileWrite,
        bytes: *const c_void,
        count: c_ulong,
    ) -> c_int {
        // SAFETY: the first member of Output is its C file-write interface,
        // and the caller keeps Output exclusively live for the save.
        let Some(output) = (unsafe { interface.cast::<Output>().as_mut() }) else {
            return 0;
        };
        if output.failed {
            return 0;
        }
        if count == 0 {
            return 1;
        }
        if bytes.is_null() || u64::from(count) > u64::from(LIMIT) - output.bytes.len() {
            output.failed = true;
            return 0;
        }
        // SAFETY: PDFium supplies count readable bytes for this callback.
        let bytes = unsafe { slice::from_raw_parts(bytes.cast::<u8>(), count as usize) };
        output.failed = output.bytes.write_all(bytes).is_err();
        c_int::from(!output.failed)
    }

    pub(super) fn run() -> ExitCode {
        match serve() {
            Ok(message) => {
                dialog(message, MB_OK | MB_ICONINFORMATION);
                ExitCode::SUCCESS
            }
            Err(message) => {
                dialog(message, MB_OK | MB_ICONERROR);
                ExitCode::FAILURE
            }
        }
    }

    fn serve() -> Result<&'static str, &'static str> {
        let mut args = std::env::args_os().skip(1);
        let path = args
            .next()
            .ok_or("Configure the absolute path to the pinned PDFium DLL.")?;
        let recipient = args.next().as_deref().map(viewer_profile).transpose()?;
        if args.next().is_some() {
            return Err("Configure the DLL path and at most one recipient profile.");
        }
        let pdfium = Pdfium::load(Path::new(&path))?;
        let (mut client, session) = Client::connect_from_launch_workspace(deadline())
            .map_err(|_| "Open this fixture from the installed protected app picker.")?;
        edit_pdf(&pdfium, &mut client, session, recipient)
    }

    fn viewer_profile(argument: &OsStr) -> Result<ProfileId, &'static str> {
        argument
            .to_str()
            .filter(|value| value.len() == 32 && value.bytes().all(|byte| byte.is_ascii_hexdigit()))
            .and_then(|value| u128::from_str_radix(value, 16).ok())
            .filter(|id| *id != 0)
            .map(|id| ProfileId(id.to_be_bytes()))
            .ok_or("Configure a valid recipient profile ID for the viewer.")
    }

    fn edit_pdf(
        api: &Pdfium,
        client: &mut Client,
        session: SessionId,
        recipient: Option<ProfileId>,
    ) -> Result<&'static str, &'static str> {
        let (mut broker, source) = LocalDocument::open(client, session, LIMIT, deadline())
            .map_err(|_| "Could not open the protected PDF handle.")?;
        let base = source.version;
        let Some(output) = prepare(api, source, broker.can_save())? else {
            return Ok("A fresh protected open verified the saved annotation and form value.");
        };
        match broker.save_buffer(base, &output, deadline, || Ok(())) {
            Ok(version) if version != base => {
                if let Some(recipient) = recipient {
                    request_view_handoff(&mut broker, version, recipient)?;
                }
                Ok(
                    "The broker confirmed the save. Reopen the synthetic PDF to verify the annotation and form value.",
                )
            }
            Err(TransferError::CommitUnconfirmed(_)) => Err(
                "The commit could not be confirmed. Reopen the synthetic PDF to check the save.",
            ),
            _ => Err("The broker did not confirm a new PDF version."),
        }
    }

    fn request_view_handoff(
        broker: &mut LocalDocument<'_>,
        version: VersionId,
        recipient: ProfileId,
    ) -> Result<(), &'static str> {
        if dialog(
            "The broker confirmed the save. Request a separate read-only approval for the configured viewer?",
            MB_OKCANCEL | MB_ICONINFORMATION,
        ) != IDOK
        {
            return Ok(());
        }
        broker.handoff(Handoff { version, recipient, mode: Mode::View }, deadline())
            .map_err(|error| match error {
                TransferError::HandoffUnconfirmed(_) => {
                    "The save was confirmed. Viewer intake is unconfirmed. Check for a pending approval before retrying."
                }
                _ => "The save was confirmed. The broker refused the viewer handoff.",
            })?;
        let version = u128::from_be_bytes(version.0);
        // Retain LocalDocument's live pipe throughout the viewer approval and
        // delivery. Ending this dialog allows the source session to close.
        dialog(
            &format!(
                "Viewer approval requested for version {version:032x}. Keep this window open until you finish checking the viewer."
            ),
            MB_OK | MB_ICONINFORMATION,
        );
        Ok(())
    }

    fn prepare(
        api: &Pdfium,
        source: DocumentReadHandle,
        editable: bool,
    ) -> Result<Option<EditBuffer>, &'static str> {
        let mut input = Input {
            file: source.file,
            length: source.length,
        };
        let mut access = FileAccess {
            length: input.length,
            read_block,
            context: std::ptr::from_mut(&mut input).cast(),
        };
        // SAFETY: the fixture calls the pinned renderer on one thread. The
        // input file and callback record outlive the document and page handles.
        unsafe { (api.init)() };
        let _library = Library(api);
        let document = Object::new(
            unsafe { (api.load)(&mut access, null_mut()) },
            api.close_document,
        )?;
        let page = verify_fixture(api, &document)?;
        let form = FormPage::new(api, &document, &page)?;
        // SAFETY: the page and all annotations belong to the same live library.
        let count = unsafe { (api.annot_count)(page.handle) };
        let widget = Object::new(unsafe { (api.get_annot)(page.handle, 0) }, api.close_annot)?;
        if !form.verify_widget(&widget) {
            return Err("The PDF does not contain the expected fixture text field.");
        }
        match count {
            2 => {
                let annot =
                    Object::new(unsafe { (api.get_annot)(page.handle, 1) }, api.close_annot)?;
                if unsafe { (api.annot_type)(annot.handle) } == FPDF_ANNOT_TEXT
                    && text_equals(NOTE, |buffer, size| unsafe {
                        (api.annot_text)(annot.handle, c"Contents".as_ptr().cast(), buffer, size)
                    })
                    && form.has_value(&widget, FIELD_VALUE)
                {
                    return Ok(None);
                }
                return Err("The saved annotation or form field value differs from the fixture.");
            }
            1 if form.has_value(&widget, "") => (),
            _ => return Err("Use the documented synthetic PDF fixture."),
        }
        if !editable {
            return Err(
                "Open the synthetic PDF through an approved edit session to annotate and fill it.",
            );
        }
        if dialog(
            "Add the annotation, fill the text field, and save a protected version?",
            MB_OKCANCEL | MB_ICONINFORMATION,
        ) != IDOK
        {
            return Err("The fixture edit was canceled.");
        }
        form.fill(&widget)?;
        drop(widget);
        drop(form);

        let annot = Object::new(
            unsafe { (api.create_annot)(page.handle, FPDF_ANNOT_TEXT) },
            api.close_annot,
        )?;
        let rectangle = Rectangle {
            left: 36.0,
            top: 280.0,
            right: 60.0,
            bottom: 256.0,
        };
        let note = terminated_wide(NOTE);
        // SAFETY: both arguments point to initialized values during synchronous
        // calls. Closing the annotation preserves it on the page.
        if unsafe { (api.set_rect)(annot.handle, &rectangle) } == 0
            || unsafe { (api.set_text)(annot.handle, c"Contents".as_ptr().cast(), note.as_ptr()) }
                == 0
        {
            return Err("PDFium could not set the fixture annotation.");
        }
        drop(annot);
        let mut output = Output {
            callbacks: FileWrite {
                version: 1,
                write_block,
            },
            bytes: EditBuffer::new(u64::from(LIMIT))
                .map_err(|_| "Could not allocate the bounded PDF output.")?,
            failed: false,
        };
        // SAFETY: PDFium writes synchronously through the C interface in Output.
        let callbacks = std::ptr::from_mut(&mut output).cast::<FileWrite>();
        let saved = unsafe { (api.save)(document.handle, callbacks, FPDF_NO_INCREMENTAL) };
        if saved == 0 || output.failed || output.bytes.is_empty() {
            return Err("PDFium could not create a complete bounded save.");
        }
        Ok(Some(output.bytes))
    }

    fn verify_fixture(api: &Pdfium, document: &Object) -> Result<Object, &'static str> {
        if !text_equals(SUBJECT, |buffer, size| unsafe {
            (api.meta_text)(
                document.handle,
                c"Subject".as_ptr().cast(),
                buffer.cast(),
                size,
            )
        }) || unsafe { (api.page_count)(document.handle) } != 1
        {
            return Err("Use the documented single-page synthetic PDF fixture.");
        }
        Object::new(
            unsafe { (api.load_page)(document.handle, 0) },
            api.close_page,
        )
    }

    fn text_equals(expected: &str, read: impl FnOnce(*mut u16, c_ulong) -> c_ulong) -> bool {
        let expected = terminated_wide(expected);
        let mut actual = Zeroizing::new(vec![0u16; expected.len()]);
        let size = (actual.len() * size_of::<u16>()) as c_ulong;
        read(actual.as_mut_ptr(), size) == size && actual.as_slice() == expected.as_slice()
    }

    fn terminated_wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain([0]).collect()
    }

    fn deadline() -> Instant {
        Instant::now() + Duration::from_secs(20)
    }

    fn dialog(message: &str, flags: u32) -> i32 {
        let message = terminated_wide(message);
        // SAFETY: both arguments are terminated and live for the dialog.
        unsafe {
            MessageBoxW(
                null_mut(),
                message.as_ptr(),
                windows_sys::core::w!("Protected PDF annotation fixture"),
                flags,
            )
        }
    }
}
