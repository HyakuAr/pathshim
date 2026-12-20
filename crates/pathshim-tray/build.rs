fn main() {
    let mut res = winresource::WindowsResource::new();
    res.set("ProductName", "PathShim");
    res.set("FileDescription", "PathShim Background Tray Watcher");
    res.compile().expect("compile Windows resources");
}
