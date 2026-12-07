# ipparse —— IP 数据包解析器

山西科技学院《计算机网络课程设计》任务一：**IP 数据包解析程序**。
C++17 + Qt 6 图形界面，Windows 平台，基于 Winsock 原始套接字（Raw Socket）实现。

---

## 一、环境

| 项 | 版本 |
|---|---|
| 编译器 | MinGW-w64 GCC 13.1.0（`D:\Qt\Tools\mingw1310_64`） |
| Qt | 6.9.1 mingw_64（`D:\Qt\6.9.1\mingw_64`） |
| CMake | 3.30.5（`D:\Qt\Tools\CMake_64`） |

## 二、编译

**方式一：Qt Creator（推荐）**

用 Qt Creator 打开工程根目录下的 `CMakeLists.txt`，首次打开会提示“配置项目”，
工具包选 **GCC 13.1.0 x86_64-w64-mingw32**（编译器为 `D:\Qt\Tools\mingw1310_64\bin\g++.exe`，
对应 Qt 6.9.1 mingw_64），然后点左下角的锤子图标构建。

> 不要选 `GCC 14.3.1 arm-none-eabi`（ARM 交叉编译器，架构不匹配）和
> `GCC 6.3.0 mingw32`（`D:\Ming64`，版本太旧，链接 Qt 6.9.1 会失败）。

产物在 Qt Creator 自动生成的构建目录（形如 `build-Desktop_Qt_6_9_1_MinGW_64_bit-Release`）里。

**方式二：命令行**

```bat
set PATH=D:\Qt\Tools\mingw1310_64\bin;D:\Qt\6.9.1\mingw_64\bin;D:\Qt\Tools\CMake_64\bin;%PATH%
cmake -G "MinGW Makefiles" -S . -B build -DCMAKE_BUILD_TYPE=Release -DCMAKE_PREFIX_PATH=D:/Qt/6.9.1/mingw_64
cmake --build build -j 8
```

产物 `build\ipparse.exe`。本机运行不需要额外的 Qt 运行库副本，
PATH 里已包含 `D:\Qt\6.9.1\mingw_64\bin`，直接双击 exe 即可。

## 三、运行

```
ipparse.exe                     图形界面（推荐演示用）
ipparse.exe logfile             图形界面，解析结果同时写入 logfile
ipparse.exe --console [logfile] 控制台模式，对应任务书原始要求，Ctrl+C 退出
ipparse.exe --selftest          解析逻辑自检，不需要管理员权限
ipparse.exe --ui-preview a.png  把界面渲染成图片（填示例数据），用来检查排版
```

> **必须以管理员身份运行**才能抓包。原始套接字（SOCK_RAW）是 Windows 的安全限制，
> 普通权限会返回 `WSAEACCES(10013)`。
> 程序启动后点“开始抓包”，若权限不足会弹窗，点“以管理员身份重启”即可，系统会弹 UAC 确认框。

演示技巧：本机空闲时抓不到几个包，可以让虚拟机里跑一下 `ping`、`apt update`、`curl`，
表格立刻就会滚起来。

## 四、任务书要求对照

| 任务书要求 | 实现情况 |
|---|---|
| 使用原始套接字捕获流经本机网卡的 IP 数据包 | `captureworker.cpp`：`SOCK_RAW` + `SIO_RCVALL` 开混杂模式 |
| 解析版本 | 表格“版本”列 |
| 解析首部长度 | 表格“首部长度”列，按 `首部长度字段 × 4` 换算 |
| 解析服务类型 | 表格“服务类型”列，并解释优先级/D-T-R 位 |
| 解析数据包总长度 | 表格“总长度”列 |
| 解析数据包标识 | 表格“标识”列 |
| 解析分段标志 | 表格“标志”列，DF / MF |
| 解析分段偏移值 | 表格“片偏移”列，注明单位为 8 字节 |
| 解析生存时间 | 表格“TTL”列 |
| 解析上层协议类型 | 表格“协议”列，显示协议名 + 协议号 |
| 解析头校验和 | 表格“首部校验和”列 |
| 解析源/目的 IP 地址 | 表格“源地址”“目的地址”列 |
| 输出解析结果 | 表格 + 选中行的“字段详解”面板（含十六进制转储） |
| 同时写入日志文件 | `ipparse.log`（或命令行/界面指定的文件），每个包一行 |
| 统计各类协议数据包数量 | “统计”页签：TCP/UDP/ICMP/IGMP/IPv6/OSPF/其他 计数与占比 |
| 能正确验证 IP 首部校验和 | “校验”列显示“正确/错误”，红色标出错误 |
| 能正确验证 ICMP 校验和 | 字段详解面板中显示 ICMP 校验和验证结果 |
| 输出格式清晰、字段完整 | 16 列表格 + 明细面板 |
| 健壮性：异常输入、权限不足等 | 报文长度/版本/首部长度校验；10013/10049 等错误码逐条翻译成中文提示 |
| 代码结构清晰、注释规范 | 解析模块与抓包模块分离，关键位置均有注释 |
| 简单友好的交互界面 | Qt 图形界面 |
| 扩展：`-n` 指定条数 | 表格默认保留最近 3000 条（`kMaxTableRows`，改这一处即可） |
| 扩展：`datasize` 指定大小 | 未实现（IP 解析不需要构造报文） |
| 扩展：输出帮助 | 界面“字段详解”页 + 本文档 |

## 五、目录结构

```
ipparse/
├── CMakeLists.txt
├── README.md
├── 界面预览.png              界面截图（示例数据渲染）
├── build/                    命令行编译产物（Qt Creator 会另建目录）
└── src/
    ├── main.cpp              入口 + 自检模式 + 控制台模式
    ├── ippacket.h            IP 首部结构体、协议号表、PacketInfo
    ├── ipparser.h/.cpp       IP 解析、校验和计算、字段明细、十六进制转储
    ├── captureworker.h/.cpp  原始套接字 + 混杂模式 + 收包线程
    └── mainwindow.h/.cpp     界面
```

## 六、核心实现说明（答辩备用）

**1. 原始套接字三步走**

```cpp
socket(AF_INET, SOCK_RAW, IPPROTO_IP);   // 拿到含 IP 首部的完整报文
bind(s, 网卡IP);                          // 绑定到具体网卡
WSAIoctl(s, SIO_RCVALL, RCVALL_ON);       // 置混杂模式
```

普通 TCP/UDP 套接字只能拿到去掉首部的数据部分，所以必须用 `SOCK_RAW`。

**2. 首部长度为什么是 `×4`**

IP 首部的 `首部长度` 字段只有 4 位，最大表示 15，单位是 4 字节，
所以实际长度 = 字段值 × 4，范围 20~60 字节。这也是为什么解析时必须先算出
首部长度，才能知道数据部分从第几个字节开始。

**3. 校验和怎么验证**

把首部按 16 位一组累加、进位回卷、取反。关键在于：**验证时要把校验和字段本身也算进去**，
正确报文的结果必然是 0。

**4. 为什么要开线程 + 批量刷新**

网卡每秒可能产生上千个包，逐个发信号会让界面线程忙死，界面直接卡住。
所以收包放在独立线程，往带互斥锁的缓冲区里塞；界面用 150ms 的定时器批量取走，
插入表格时先 `setUpdatesEnabled(false)` 冻结重绘，插完再恢复。

**5. 一个字节里怎么拆两个字段**

`版本` 和 `首部长度` 共用第一个字节：

```cpp
version  = verIhl >> 4;         // 高 4 位
ihlWords = verIhl & 0x0F;       // 低 4 位
```

`标志` 和 `片偏移` 共用一个 16 位字段，同理按位与拆分。

## 七、可能的扩展方向

- 抓包过滤（只抓某个 IP / 端口）
- 导出 `.pcap` 文件，可用 Wireshark 打开交叉验证（答辩很有说服力）
- 实时吞吐量曲线
- IP 分片重组演示
