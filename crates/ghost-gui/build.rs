fn main() {
    #[cfg(target_os = "windows")]
    {
        let mut res = winres::WindowsResource::new();
        res.set_icon("../../assets/logo.ico");
        res.set("ProductName", "GHOST DEFENDER");
        res.set("FileDescription", "GHOST DEFENDER Native Cybersecurity Command Center");
        let _ = res.compile();
    }
}
