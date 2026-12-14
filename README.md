# screenshot-restoration-tool
通过DLL注入形式，修改WDA属性，解除exe程序截图保护功能。

具体使用方法：

需要先从Python官网下载并安装最新版Python

下载并进入到项目根目录

执行 `python.exe wda_manager.py --build-only --arch x64` 生成对应DLL文件

执行 `python.exe wda_manager.py XXX.exe` 修改对应指定XXX.exe程序的WDA属性，解除该进程截屏限制