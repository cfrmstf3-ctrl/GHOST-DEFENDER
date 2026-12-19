fn main() {
    #[cfg(target_os = "windows")]
    {
        let mut res = winres::WindowsResource::new();
        res.set_icon("../assets/logo.ico");
        res.set("ProductName", "GHOST DEFENDER Setup");
        res.set("FileDescription", "GHOST DEFENDER v1.0.0 Native Windows Installer");
        let _ = res.compile();
    }
}
