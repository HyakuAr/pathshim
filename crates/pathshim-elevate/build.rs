fn main() {
    let mut res = winresource::WindowsResource::new();
    res.set("ProductName", "PathShim");
    res.set("FileDescription", "PathShim System PATH Elevation Helper");
    res.compile().expect("compile Windows resources");
}
