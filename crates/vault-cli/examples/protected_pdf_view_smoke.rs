//! Disposable adapter that renders PDF pages from a brokered read handle.

#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    native::run()
}

#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    eprintln!("This fixture requires the installed Mexasafe broker on Windows.");
    std::process::ExitCode::FAILURE
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod native {
    use std::{
        cell::RefCell,
        process::ExitCode,
        ptr::{null, null_mut},
        time::{Duration, Instant},
    };

    use vault_cli::protected_com_stream;
    use vault_protocol::{
        Command, Request, RequestId, SessionId, Success, VersionId, broker::Mode, document::reader,
        windows::Client,
    };
    use windows::{
        Data::Pdf::{PdfDocument, PdfPageRenderOptions},
        Graphics::Imaging::{
            BitmapAlphaMode, BitmapDecoder, BitmapEncoder, BitmapPixelFormat, BitmapTransform,
            ColorManagementMode, ExifOrientationMode,
        },
        Storage::Streams::{IRandomAccessStream, InMemoryRandomAccessStream},
        Win32::System::WinRT::{
            BSOS_DEFAULT, CreateRandomAccessStreamOverStream, RO_INIT_MULTITHREADED, RoInitialize,
            RoUninitialize,
        },
        core::Array,
    };
    use windows_sys::{
        Win32::{
            Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM},
            Graphics::Gdi::{
                BI_RGB, BITMAPINFO, BeginPaint, COLOR_WINDOW, DIB_RGB_COLORS, EndPaint,
                InvalidateRect, PAINTSTRUCT, SRCCOPY, StretchDIBits,
            },
            System::LibraryLoader::GetModuleHandleW,
            UI::Input::KeyboardAndMouse::{VK_END, VK_HOME, VK_LEFT, VK_RIGHT},
            UI::WindowsAndMessaging::{
                CS_HREDRAW, CS_VREDRAW, CW_USEDEFAULT, CreateWindowExW, DefWindowProcW,
                DestroyWindow, DispatchMessageW, GetClientRect, GetMessageW, IDC_ARROW,
                LoadCursorW, MB_ICONERROR, MB_OK, MSG, MessageBoxW, PostQuitMessage,
                RegisterClassW, SW_SHOW, SetWindowDisplayAffinity, SetWindowTextW, ShowWindow,
                WDA_EXCLUDEFROMCAPTURE, WM_DESTROY, WM_KEYDOWN, WM_PAINT, WNDCLASSW,
                WS_OVERLAPPEDWINDOW,
            },
        },
        core::w,
    };
    use zeroize::Zeroize;

    const MAX_INPUT: u32 = 16 * 1024 * 1024;
    const MAX_EDGE: u32 = 1024;
    const MAX_ENCODED: u64 = 8 * 1024 * 1024;

    struct Raster {
        width: u32,
        height: u32,
        pixels: Array<u8>,
    }

    struct Preview {
        document: PdfDocument,
        _source: IRandomAccessStream,
        pages: u32,
        version: VersionId,
    }

    impl Drop for Raster {
        fn drop(&mut self) {
            self.pixels[..].zeroize();
        }
    }

    struct Apartment;

    impl Drop for Apartment {
        fn drop(&mut self) {
            // SAFETY: this guard is dropped on the thread that initialized WinRT.
            unsafe { RoUninitialize() };
        }
    }

    thread_local! {
        static PAGE: RefCell<Option<Raster>> = const { RefCell::new(None) };
    }

    pub(super) fn run() -> ExitCode {
        let Ok((mut client, session)) = Client::connect_from_launch_workspace(deadline()) else {
            return fail(w!(
                "Open this fixture from the installed protected app picker."
            ));
        };
        // SAFETY: this is the fixture's main thread. The guard balances success.
        if unsafe { RoInitialize(RO_INIT_MULTITHREADED) }.is_err() {
            return fail(w!("The Windows PDF renderer could not be initialized."));
        }
        let _apartment = Apartment;
        let Ok(pdf) = read_pdf(&mut client, session) else {
            return fail(w!("The protected PDF could not be opened."));
        };
        // The client stays connected until the protected window closes.
        if let Err(message) = show(pdf, &mut client, session) {
            return fail(message);
        }
        ExitCode::SUCCESS
    }

    fn fail(message: windows_sys::core::PCWSTR) -> ExitCode {
        // SAFETY: both pointers refer to NUL-terminated static strings.
        unsafe {
            MessageBoxW(
                null_mut(),
                message,
                w!("Protected PDF preview"),
                MB_OK | MB_ICONERROR,
            );
        }
        ExitCode::FAILURE
    }

    fn deadline() -> Instant {
        Instant::now() + Duration::from_secs(20)
    }

    fn request_id() -> Result<RequestId, ()> {
        let mut id = [0; 16];
        getrandom::fill(&mut id).map_err(|_| ())?;
        Ok(RequestId(id))
    }

    fn require_live_session(client: &mut Client, session: SessionId) -> Result<(), ()> {
        let request = Request {
            version: vault_protocol::PROTOCOL_VERSION,
            id: request_id()?,
            command: Command::SessionStatus { session },
        };
        let reply = client
            .call(&request, Instant::now() + Duration::from_secs(2))
            .map_err(|_| ())?;
        matches!(reply.outcome, Ok(Success::SessionActive))
            .then_some(())
            .ok_or(())
    }

    fn read_pdf(client: &mut Client, session: SessionId) -> Result<Preview, ()> {
        let source = client
            .open_document_handle(
                reader::Request {
                    id: request_id()?,
                    session,
                    limit: MAX_INPUT,
                    report_access: true,
                },
                deadline(),
            )
            .map_err(|_| ())?
            .map_err(|_| ())?;
        if source.length == 0 || source.length > MAX_INPUT || source.access != Some(Mode::View) {
            return Err(());
        }
        let version = source.version;
        let stream = protected_com_stream::open(source).map_err(|_| ())?;
        // SAFETY: The WinRT apartment is active and holds the stream while
        // the in-process renderer consumes its read-only data.
        let input: IRandomAccessStream =
            unsafe { CreateRandomAccessStreamOverStream(&stream, BSOS_DEFAULT) }.map_err(|_| ())?;
        let document = PdfDocument::LoadFromStreamAsync(&input)
            .and_then(|load| load.join())
            .map_err(|_| ())?;
        let pages = document.PageCount().map_err(|_| ())?;
        (pages > 0)
            .then_some(Preview {
                document,
                _source: input,
                pages,
                version,
            })
            .ok_or(())
    }

    fn render(document: &PdfDocument, page: u32) -> windows::core::Result<Option<Raster>> {
        let page = document.GetPage(page)?;
        let size = page.Size()?;
        if !(size.Width.is_finite()
            && size.Height.is_finite()
            && size.Width > 0.0
            && size.Height > 0.0)
        {
            return Ok(None);
        }
        let scale = (MAX_EDGE as f64 / f64::from(size.Width.max(size.Height))).min(1.0);
        let options = PdfPageRenderOptions::new()?;
        options.SetDestinationWidth((f64::from(size.Width) * scale).round().max(1.0) as u32)?;
        options.SetDestinationHeight((f64::from(size.Height) * scale).round().max(1.0) as u32)?;
        options.SetBitmapEncoderId(BitmapEncoder::PngEncoderId()?)?;
        let output = InMemoryRandomAccessStream::new()?;
        page.RenderWithOptionsToStreamAsync(&output, &options)?
            .join()?;
        page.Close()?;
        if output.Size()? > MAX_ENCODED {
            return Ok(None);
        }
        output.Seek(0)?;
        let image =
            BitmapDecoder::CreateWithIdAsync(BitmapDecoder::PngDecoderId()?, &output)?.join()?;
        let (width, height) = (image.PixelWidth()?, image.PixelHeight()?);
        if width == 0 || height == 0 || width > MAX_EDGE || height > MAX_EDGE {
            return Ok(None);
        }
        let pixels = image
            .GetPixelDataTransformedAsync(
                BitmapPixelFormat::Bgra8,
                BitmapAlphaMode::Ignore,
                &BitmapTransform::new()?,
                ExifOrientationMode::IgnoreExifOrientation,
                ColorManagementMode::DoNotColorManage,
            )?
            .join()?
            .DetachPixelData()?;
        let raster = Raster {
            width,
            height,
            pixels,
        };
        Ok((raster.pixels.len() == (width * height * 4) as usize).then_some(raster))
    }

    fn show(
        pdf: Preview,
        client: &mut Client,
        session: SessionId,
    ) -> Result<(), windows_sys::core::PCWSTR> {
        let window_error = w!("The protected page window could not be opened.");
        // SAFETY: all window calls and the message pump run on this thread.
        unsafe {
            let instance = GetModuleHandleW(null());
            let class = WNDCLASSW {
                style: CS_HREDRAW | CS_VREDRAW,
                lpfnWndProc: Some(window_proc),
                hInstance: instance,
                hCursor: LoadCursorW(null_mut(), IDC_ARROW),
                hbrBackground: (COLOR_WINDOW + 1) as _,
                lpszClassName: w!("MexasafeProtectedPdfSmoke"),
                ..Default::default()
            };
            if instance.is_null() || RegisterClassW(&class) == 0 {
                return Err(window_error);
            }
            let window = CreateWindowExW(
                0,
                class.lpszClassName,
                w!("Protected PDF preview"),
                WS_OVERLAPPEDWINDOW,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                680,
                820,
                null_mut(),
                null_mut(),
                instance,
                null(),
            );
            if window.is_null() {
                return Err(window_error);
            }
            if SetWindowDisplayAffinity(window, WDA_EXCLUDEFROMCAPTURE) == 0 {
                DestroyWindow(window);
                return Err(window_error);
            }
            let result = run_window(window, &pdf, client, session);
            PAGE.with(|page| page.replace(None));
            if result.is_err() {
                DestroyWindow(window);
            }
            result
        }
    }

    fn run_window(
        window: HWND,
        pdf: &Preview,
        client: &mut Client,
        session: SessionId,
    ) -> Result<(), windows_sys::core::PCWSTR> {
        let mut current = 0;
        present_page(window, pdf, current, client, session)?;
        let mut message = MSG::default();
        // SAFETY: the window is owned by this thread, and the message is writable.
        unsafe {
            ShowWindow(window, SW_SHOW);
            loop {
                match GetMessageW(&mut message, null_mut(), 0, 0) {
                    -1 => return Err(w!("The protected preview could not continue.")),
                    0 => return Ok(()),
                    _ => (),
                }
                if message.hwnd == window && message.message == WM_KEYDOWN {
                    let next = match message.wParam as u16 {
                        VK_LEFT => current.saturating_sub(1),
                        VK_RIGHT => (current + 1).min(pdf.pages - 1),
                        VK_HOME => 0,
                        VK_END => pdf.pages - 1,
                        _ => current,
                    };
                    if next != current {
                        present_page(window, pdf, next, client, session)?;
                        current = next;
                        continue;
                    }
                }
                DispatchMessageW(&message);
            }
        }
    }

    fn present_page(
        window: HWND,
        pdf: &Preview,
        page: u32,
        client: &mut Client,
        session: SessionId,
    ) -> Result<(), windows_sys::core::PCWSTR> {
        let locked = w!("The protected session has ended.");
        let render_error = w!("The protected PDF page could not be rendered.");
        require_live_session(client, session).map_err(|_| locked)?;
        PAGE.with(|current| current.replace(None));
        let raster = render(&pdf.document, page)
            .map_err(|_| render_error)?
            .ok_or(render_error)?;
        require_live_session(client, session).map_err(|_| locked)?;
        let title: Vec<_> = format!(
            "Version {:032x} · Protected PDF preview · Page {} of {} · ← / →",
            u128::from_be_bytes(pdf.version.0),
            page + 1,
            pdf.pages
        )
        .encode_utf16()
        .chain([0])
        .collect();
        PAGE.with(|current| current.replace(Some(raster)));
        // SAFETY: the current thread owns the window and the title lives through the call.
        unsafe {
            SetWindowTextW(window, title.as_ptr());
            InvalidateRect(window, null(), 1);
        }
        Ok(())
    }

    unsafe extern "system" fn window_proc(
        window: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        // SAFETY: Windows supplies a valid window and message. Paint pointers
        // and pixel data stay live through each synchronous GDI call.
        unsafe {
            match msg {
                WM_PAINT => {
                    let mut paint = PAINTSTRUCT::default();
                    let dc = BeginPaint(window, &mut paint);
                    let mut area = RECT::default();
                    if !dc.is_null() && GetClientRect(window, &mut area) != 0 {
                        PAGE.with_borrow(|page| {
                            if let Some(page) = page {
                                let mut info = BITMAPINFO::default();
                                info.bmiHeader.biSize = size_of_val(&info.bmiHeader) as u32;
                                info.bmiHeader.biWidth = page.width as i32;
                                info.bmiHeader.biHeight = -(page.height as i32);
                                info.bmiHeader.biPlanes = 1;
                                info.bmiHeader.biBitCount = 32;
                                info.bmiHeader.biCompression = BI_RGB;
                                let scale = (f64::from(area.right) / f64::from(page.width))
                                    .min(f64::from(area.bottom) / f64::from(page.height));
                                let width = (f64::from(page.width) * scale) as i32;
                                let height = (f64::from(page.height) * scale) as i32;
                                if width > 0 && height > 0 {
                                    StretchDIBits(
                                        dc,
                                        (area.right - width) / 2,
                                        (area.bottom - height) / 2,
                                        width,
                                        height,
                                        0,
                                        0,
                                        page.width as i32,
                                        page.height as i32,
                                        page.pixels.as_ptr().cast(),
                                        &info,
                                        DIB_RGB_COLORS,
                                        SRCCOPY,
                                    );
                                }
                            }
                        });
                    }
                    EndPaint(window, &paint);
                    0
                }
                WM_DESTROY => {
                    PostQuitMessage(0);
                    0
                }
                _ => DefWindowProcW(window, msg, wparam, lparam),
            }
        }
    }
}
