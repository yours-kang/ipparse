#include "mainwindow.h"
#include "captureworker.h"
#include "ipparser.h"
#include "ippacket.h"

#include <QApplication>
#include <QAbstractSocket>
#include <QDateTime>
#include <QFile>
#include <QHostAddress>
#include <QNetworkInterface>
#include <QPixmap>
#include <QStringList>
#include <QThread>
#include <QVector>

#include <windows.h>

#include <atomic>
#include <cstdio>

namespace {

/* --------------------------------------------------------------------------
 * 图形界面程序没有自带的控制台窗口，这里按需接一个：从 cmd 启动就接管父窗口，
 * 从资源管理器双击就新开一个。--console 与 --selftest 两种模式都要用。
 * -------------------------------------------------------------------------- */
void setupConsole()
{
    // 如果输出已经被重定向到文件或管道（例如 --selftest > 结果.txt），
    // 就直接沿用这个句柄，不要去抢控制台，否则内容只进控制台、文件里会是空的
    const HANDLE outHandle = GetStdHandle(STD_OUTPUT_HANDLE);
    const DWORD  outType   = (outHandle && outHandle != INVALID_HANDLE_VALUE)
                                 ? GetFileType(outHandle) : FILE_TYPE_UNKNOWN;
    if (outType == FILE_TYPE_DISK || outType == FILE_TYPE_PIPE)
        return;

    if (!AttachConsole(ATTACH_PARENT_PROCESS))
        AllocConsole();

    std::freopen("CONOUT$", "w", stdout);
    std::freopen("CONOUT$", "w", stderr);
    SetConsoleOutputCP(CP_UTF8);        // 保证中文正常显示
    SetConsoleTitleW(L"ipparse 控制台模式");
}

void say(const QString &text)
{
    std::printf("%s\n", text.toUtf8().constData());
}

/* Ctrl+C 的处理：任务书要求"按 Ctrl+C 退出"，控制台模式下由这里接管 */
std::atomic<bool> g_stopRequested{ false };

BOOL WINAPI consoleCtrlHandler(DWORD event)
{
    if (event == CTRL_C_EVENT || event == CTRL_BREAK_EVENT || event == CTRL_CLOSE_EVENT) {
        g_stopRequested = true;
        return TRUE;        // 返回 TRUE 表示已处理，不让系统直接杀进程
    }
    return FALSE;
}

/* 取第一块已启用、非环回的网卡及其 IPv4 地址 */
QString defaultAdapterIp(QString *adapterName = nullptr)
{
    for (const QNetworkInterface &iface : QNetworkInterface::allInterfaces()) {
        const auto flags = iface.flags();
        if (!(flags & QNetworkInterface::IsUp))
            continue;
        if (flags & QNetworkInterface::IsLoopBack)
            continue;

        for (const QNetworkAddressEntry &entry : iface.addressEntries()) {
            if (entry.ip().protocol() != QAbstractSocket::IPv4Protocol)
                continue;
            if (adapterName)
                *adapterName = iface.humanReadableName();
            return entry.ip().toString();
        }
    }
    return QString();
}

/* ==========================================================================
 * 自检模式：不需要管理员权限，用来证明"解析逻辑"本身是对的
 *
 * 做法：
 *   1. 手工按 RFC 791 / RFC 792 拼一个 28 字节的 IPv4 + ICMP 回显请求包；
 *   2. 用 checksum16 算出两个校验和填回去（等于模拟发送端的行为）；
 *   3. 再交给 IpParser::parse 解析，逐字段核对；
 *   4. 另外喂两个畸形报文，确认能被正确拒绝。
 * ========================================================================== */
int runSelfTest()
{
    setupConsole();

    int failed = 0;
    auto check = [&failed](bool ok, const QString &what) {
        say((ok ? QStringLiteral("  [通过] ") : QStringLiteral("  [失败] ")) + what);
        if (!ok)
            ++failed;
    };

    say(QStringLiteral("========== ipparse 自检 =========="));
    say(QStringLiteral("1) 构造一个 IPv4 + ICMP 回显请求报文（共 28 字节）"));

    quint8 pkt[28] = { 0 };
    pkt[0]  = 0x45;                            // 版本 4，首部长度 5×4 = 20 字节
    pkt[1]  = 0x00;                            // 服务类型：默认
    pkt[2]  = 0x00; pkt[3] = 28;               // 总长度 28
    pkt[4]  = 0x12; pkt[5] = 0x34;             // 标识 0x1234
    pkt[6]  = 0x40; pkt[7] = 0x00;             // 标志 DF=1，片偏移 0
    pkt[8]  = 64;                              // TTL 64
    pkt[9]  = 1;                               // 上层协议 ICMP
    pkt[10] = 0x00; pkt[11] = 0x00;            // 首部校验和先置 0，稍后回填
    pkt[12] = 192; pkt[13] = 168; pkt[14] = 1; pkt[15] = 10;   // 源 192.168.1.10
    pkt[16] = 192; pkt[17] = 168; pkt[18] = 1; pkt[19] = 1;    // 目的 192.168.1.1

    pkt[20] = 8;  pkt[21] = 0;                 // ICMP 类型 8（回显请求），代码 0
    pkt[22] = 0x00; pkt[23] = 0x00;            // ICMP 校验和先置 0
    pkt[24] = 0x00; pkt[25] = 0x01;            // 标识符
    pkt[26] = 0x00; pkt[27] = 0x01;            // 序列号

    const quint16 ipSum   = IpParser::checksum16(pkt, 20);
    pkt[10] = quint8(ipSum >> 8);  pkt[11] = quint8(ipSum & 0xFF);
    const quint16 icmpSum = IpParser::checksum16(pkt + 20, 8);
    pkt[22] = quint8(icmpSum >> 8); pkt[23] = quint8(icmpSum & 0xFF);

    say(QStringLiteral("   计算得 IP 首部校验和 = %1，ICMP 校验和 = %2")
            .arg(QString::asprintf("0x%04X", unsigned(ipSum)))
            .arg(QString::asprintf("0x%04X", unsigned(icmpSum))));

    say(QStringLiteral("2) 解析并逐字段核对"));
    PacketInfo info;
    QString    err;
    const bool parsed = IpParser::parse(pkt, 28, QDateTime::currentMSecsSinceEpoch(), 1, info, &err);
    check(parsed, QStringLiteral("报文能被正常解析") + (parsed ? QString() : QStringLiteral("（%1）").arg(err)));
    if (!parsed) {
        say(QStringLiteral("自检无法继续"));
        return 1;
    }

    info.head = QByteArray(reinterpret_cast<const char *>(pkt), 28);

    check(info.version == 4,          QStringLiteral("版本号 = 4"));
    check(info.headerLen == 20,       QStringLiteral("首部长度 = 20 字节"));
    check(info.totalLen == 28,        QStringLiteral("总长度 = 28 字节"));
    check(info.tos == 0,              QStringLiteral("服务类型 = 0x00"));
    check(info.ident == 0x1234,       QStringLiteral("标识 = 0x1234"));
    check(info.flagDF && !info.flagMF, QStringLiteral("标志 DF=1、MF=0"));
    check(info.fragOffset == 0,       QStringLiteral("片偏移 = 0"));
    check(info.ttl == 64,             QStringLiteral("生存时间 = 64"));
    check(info.protocol == 1,         QStringLiteral("上层协议 = ICMP(1)"));
    check(info.headerChecksum == ipSum, QStringLiteral("首部校验和字段取回的值与计算值一致"));
    check(info.headerChecksumOk,      QStringLiteral("首部校验和验证通过"));
    check(info.srcIp == QStringLiteral("192.168.1.10"), QStringLiteral("源地址 = 192.168.1.10"));
    check(info.dstIp == QStringLiteral("192.168.1.1"),  QStringLiteral("目的地址 = 192.168.1.1"));
    check(info.dataLen == 8,          QStringLiteral("数据长度 = 8 字节"));
    check(info.hasIcmp && info.icmpType == 8, QStringLiteral("ICMP 类型 = 8（回显请求）"));
    check(info.icmpChecksumOk,        QStringLiteral("ICMP 校验和验证通过"));

    say(QStringLiteral("3) 畸形报文应被拒绝"));
    quint8 shortPkt[10] = { 0 };
    PacketInfo dummy;
    check(!IpParser::parse(shortPkt, 10, 0, 0, dummy, nullptr),
          QStringLiteral("长度不足 20 字节的报文被拒绝"));

    quint8 badVer[20] = { 0 };
    badVer[0] = 0x65;                       // 版本写成 6，非法
    badVer[3] = 20;
    check(!IpParser::parse(badVer, 20, 0, 0, dummy, nullptr),
          QStringLiteral("版本号不是 4 的报文被拒绝"));

    quint8 badIhl[20] = { 0 };
    badIhl[0] = 0x44;                       // 首部长度字段 4，小于最小值 5
    badIhl[3] = 20;
    check(!IpParser::parse(badIhl, 20, 0, 0, dummy, nullptr),
          QStringLiteral("首部长度不足 20 字节的报文被拒绝"));

    // 顺便探测一下当前进程能不能创建原始套接字，方便判断是否需要提权
    say(QStringLiteral("4) 原始套接字权限探测（只创建不抓包）"));
    CaptureWorker probe;
    QString probeErr;
    const QString ip = defaultAdapterIp();
    if (ip.isEmpty()) {
        say(QStringLiteral("    未找到可用网卡，跳过探测"));
    } else if (probe.prepare(ip, &probeErr)) {
        say(QStringLiteral("    成功：当前进程可以创建原始套接字（%1）").arg(ip));
    } else {
        say(QStringLiteral("    失败：%1").arg(probeErr));
    }

    say(QStringLiteral("========== 自检结束：%1 ==========")
            .arg(failed == 0 ? QStringLiteral("全部通过") : QStringLiteral("有 %1 项失败").arg(failed)));
    return failed == 0 ? 0 : 1;
}

/* ==========================================================================
 * 控制台模式：对应任务书 "ipparse logfile" 的用法
 *   - 结果同时输出到标准输出和日志文件
 *   - 按 Ctrl+C 退出（由 consoleCtrlHandler 接管）
 * ========================================================================== */
int runConsoleMode(const QString &logPath)
{
    setupConsole();
    SetConsoleCtrlHandler(consoleCtrlHandler, TRUE);

    QString adapterName;
    const QString ip = defaultAdapterIp(&adapterName);
    if (ip.isEmpty()) {
        say(QStringLiteral("未找到可用的 IPv4 网卡，请检查网络连接"));
        return 2;
    }
    say(QStringLiteral("[ipparse] 监听网卡：%1 (%2)").arg(adapterName, ip));

    CaptureWorker worker;
    QString error;
    if (!worker.prepare(ip, &error)) {
        say(QStringLiteral("[ipparse] 打开原始套接字失败：%1").arg(error));
        return 3;
    }

    const QString path = logPath.isEmpty() ? QStringLiteral("ipparse.log") : logPath;
    QFile log(path);
    if (!log.open(QIODevice::WriteOnly | QIODevice::Truncate | QIODevice::Text)) {
        say(QStringLiteral("[ipparse] 日志文件打开失败：%1（继续只向屏幕输出）").arg(log.errorString()));
    } else {
        log.write("# ipparse 抓包日志  开始时间: "
                  + QDateTime::currentDateTime().toString(QStringLiteral("yyyy-MM-dd HH:mm:ss")).toUtf8()
                  + "\n# 网卡: " + ip.toUtf8() + "\n");
        log.flush();
    }

    say(QStringLiteral("[ipparse] 开始抓包，按 Ctrl+C 结束……\n"));

    worker.start();

    quint64 total = 0;
    while (!g_stopRequested.load()) {
        const QVector<PacketInfo> batch = worker.takePending(500);
        for (const PacketInfo &p : batch) {
            const QString line = IpParser::toLogLine(p);
            say(line);
            if (log.isOpen()) {
                log.write(line.toUtf8());
                log.write("\n");
            }
            ++total;
        }
        if (log.isOpen())
            log.flush();
        QThread::msleep(100);
    }

    SetConsoleCtrlHandler(consoleCtrlHandler, FALSE);
    worker.stopCapture();

    // 收尾：把缓冲区里剩下的包也输出掉
    for (const PacketInfo &p : worker.takePending(500)) {
        const QString line = IpParser::toLogLine(p);
        say(line);
        if (log.isOpen()) {
            log.write(line.toUtf8());
            log.write("\n");
        }
        ++total;
    }
    if (log.isOpen()) {
        log.close();
    }

    const QString reason = worker.abortReason();
    if (!reason.isEmpty())
        say(QStringLiteral("\n[ipparse] 抓包被中断：%1").arg(reason));

    say(QStringLiteral("\n[ipparse] 已退出，共输出 %1 条记录，日志文件：%2").arg(total).arg(path));
    return 0;
}

} // namespace

/* ==========================================================================
 * 入口
 * 支持三种用法：
 *   ipparse.exe                 图形界面
 *   ipparse.exe logfile         图形界面，并把解析结果写入 logfile
 *   ipparse.exe --console [log] 控制台模式（对应任务书原始要求）
 *   ipparse.exe --selftest      解析逻辑自检，不需要管理员权限
 * ========================================================================== */
int main(int argc, char *argv[])
{
    QApplication app(argc, argv);
    app.setApplicationName(QStringLiteral("ipparse"));
    app.setApplicationVersion(QStringLiteral("1.0"));
    app.setApplicationDisplayName(QStringLiteral("IP 数据包解析器"));

    // PacketInfo 要放进 QVariant 才方便随表格行一起保存，必须先注册
    qRegisterMetaType<PacketInfo>("PacketInfo");

    bool    selfTest   = false;
    bool    console    = false;
    QString logPath;
    QString previewPath;

    const QStringList args = QCoreApplication::arguments();
    for (int i = 1; i < args.size(); ++i) {
        const QString &a = args.at(i);
        if (a == QLatin1String("--selftest") || a == QLatin1String("-t")) {
            selfTest = true;
        } else if (a == QLatin1String("--console") || a == QLatin1String("-c")) {
            console = true;
        } else if (a == QLatin1String("--ui-preview") && i + 1 < args.size()) {
            previewPath = args.at(++i);     // 只做界面截图，不抓包
        } else if (!a.startsWith(QLatin1Char('-'))) {
            logPath = a;                    // ipparse logfile
        }
    }

    if (selfTest)
        return runSelfTest();

    if (console)
        return runConsoleMode(logPath);

    if (!previewPath.isEmpty()) {
        // 仅用于检查界面排版：塞入示例数据后把整个窗口渲染成图片
        MainWindow preview;
        preview.previewWithSampleData();
        preview.show();
        QApplication::processEvents();
        const QPixmap shot = preview.grab();
        return shot.save(previewPath) ? 0 : 1;
    }

    MainWindow window;
    if (!logPath.isEmpty())
        window.setLogFile(logPath);
    window.show();

    return app.exec();
}
