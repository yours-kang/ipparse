#include "captureworker.h"
#include "ipparser.h"

#include <QDateTime>

/* 头文件顺序很关键：必须先包含 winsock2.h，再包含 windows.h，
 * 否则 windows.h 会先把老版本的 winsock.h 拉进来，二者冲突。 */
#ifndef WIN32_LEAN_AND_MEAN
#  define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#  define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mstcpip.h>      // SIO_RCVALL：把网卡置为混杂（监听）模式
#include <windows.h>

namespace {

constexpr int kMaxPending   = 5000;    // 缓冲区上限，超过就丢最老的包
constexpr int kRecvTimeoutMs = 300;    // 收包超时，用于及时响应"停止"请求
constexpr DWORD kRecvBufSize = 4u * 1024u * 1024u;  // 加大内核接收缓冲，减少丢包

/* 把 Winsock 错误码翻译成给用户看的说明 */
QString socketErrorText(int code)
{
    switch (code) {
    case WSAEACCES:
        return QStringLiteral("权限不足（10013）：原始套接字需要管理员权限，"
                              "请右键“以管理员身份运行”");
    case WSAEADDRNOTAVAIL:
        return QStringLiteral("网卡地址不可用（10049）：该网卡可能已被禁用或 IP 已变更");
    case WSAEADDRINUSE:
        return QStringLiteral("地址已被占用（10048）：可能有别的抓包程序正在使用该网卡");
    case WSAENETDOWN:
        return QStringLiteral("网络子系统失效（10050）：网卡或驱动异常");
    case WSAENOBUFS:
        return QStringLiteral("系统缓冲区不足（10055）：请关闭占用内存的程序后重试");
    case WSAEINVAL:
        return QStringLiteral("参数无效（10022）：混杂模式设置被拒绝");
    case WSAEINTR:
        return QStringLiteral("调用被中断（10004）");
    default:
        return QStringLiteral("套接字错误，错误码 %1：%2")
            .arg(code).arg(QString::fromLocal8Bit(strerror(code)));
    }
}

/* 关闭抓包用的原始套接字
 *
 * 关闭前先显式把网卡从混杂模式切回正常模式（RCVALL_OFF），再关套接字。
 * 严格说，套接字一关，混杂设置就随句柄一起失效了，这里多做一步是为了：
 *   1. 主动收尾，不依赖系统回收兜底，行为更可控；
 *   2. 停止抓包后网卡立刻恢复"只收发给本机的帧"，不必等进程退出。
 * RCVALL_OFF 失败不影响后续流程（例如套接字已经异常了），忽略返回值。 */
void closeCaptureSocket(SOCKET s)
{
    if (s == INVALID_SOCKET)
        return;

    int   rcvAllOff = RCVALL_OFF;     // 0，表示关闭混杂模式
    DWORD bytesRet  = 0;
    ::WSAIoctl(s, SIO_RCVALL,
               &rcvAllOff, sizeof(rcvAllOff),
               nullptr, 0, &bytesRet, nullptr, nullptr);

    ::closesocket(s);
}

} // namespace

CaptureWorker::CaptureWorker(QObject *parent)
    : QThread(parent)
{
    // 线程对象本身留在 GUI 线程，run() 才在新线程里执行
}

CaptureWorker::~CaptureWorker()
{
    stopCapture();
}

/* ==========================================================================
 * 打开原始套接字
 *
 * 三步走：
 *   1. socket(AF_INET, SOCK_RAW, IPPROTO_IP)
 *      —— 原始套接字让应用程序直接拿到"含 IP 首部"的完整报文，
 *         普通 TCP/UDP 套接字只能拿到去掉首部的数据部分。
 *   2. bind 到指定网卡的 IPv4 地址
 *      —— 不绑定就不知道从哪块网卡收，Windows 要求先 bind 才能开混杂模式。
 *   3. WSAIoctl(SIO_RCVALL, RCVALL_ON)
 *      —— 把网卡置为混杂模式，收到的包不再只限本机地址。
 * ========================================================================== */
bool CaptureWorker::prepare(const QString &adapterIp, QString *error)
{
    auto fail = [error](const QString &why) {
        if (error)
            *error = why;
        return false;
    };

    if (m_sock != quintptr(-1)) {           // 上一次没关干净，先关掉（含恢复混杂模式）
        closeCaptureSocket(SOCKET(m_sock));
        m_sock = quintptr(-1);
    }

    // Winsock 初始化：整个进程只需一次，用静态标志防止重复初始化
    static bool wsaReady = false;
    if (!wsaReady) {
        WSADATA wsaData{};
        if (::WSAStartup(MAKEWORD(2, 2), &wsaData) != 0)
            return fail(QStringLiteral("Winsock 初始化失败（WSAStartup）"));
        wsaReady = true;
    }

    // ---- 1. 创建原始套接字 ----
    SOCKET s = ::socket(AF_INET, SOCK_RAW, IPPROTO_IP);
    if (s == INVALID_SOCKET)
        return fail(socketErrorText(::WSAGetLastError()));

    // ---- 2. 绑定到网卡地址 ----
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port   = 0;                    // 原始套接字忽略端口
    const QByteArray ipBytes = adapterIp.toLatin1();
    if (::inet_pton(AF_INET, ipBytes.constData(), &addr.sin_addr) != 1) {
        ::closesocket(s);
        return fail(QStringLiteral("网卡地址格式不正确：%1").arg(adapterIp));
    }

    if (::bind(s, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) == SOCKET_ERROR) {
        const int err = ::WSAGetLastError();
        ::closesocket(s);
        return fail(QStringLiteral("绑定网卡失败。%1").arg(socketErrorText(err)));
    }

    // ---- 3. 开启混杂模式 ----
    int  rcvAllOn  = RCVALL_ON;
    DWORD bytesRet = 0;
    if (::WSAIoctl(s, SIO_RCVALL,
                   &rcvAllOn, sizeof(rcvAllOn),
                   nullptr, 0, &bytesRet, nullptr, nullptr) == SOCKET_ERROR) {
        const int err = ::WSAGetLastError();
        ::closesocket(s);
        return fail(QStringLiteral("开启混杂模式失败。%1").arg(socketErrorText(err)));
    }

    // 收包超时：recv 最多阻塞 300ms 就返回一次，好让循环有机会检查停止标志
    DWORD timeoutMs = kRecvTimeoutMs;
    ::setsockopt(s, SOL_SOCKET, SO_RCVTIMEO,
                 reinterpret_cast<const char *>(&timeoutMs), sizeof(timeoutMs));

    // 加大接收缓冲区，高流量时能少丢一些包
    ::setsockopt(s, SOL_SOCKET, SO_RCVBUF,
                 reinterpret_cast<const char *>(&kRecvBufSize), sizeof(kRecvBufSize));

    m_sock      = quintptr(s);
    m_adapterIp = adapterIp;
    setAbortReason(QString());

    {
        QMutexLocker lock(&m_mutex);
        m_pending.clear();
    }
    resetCounters();

    return true;
}

/* ==========================================================================
 * 收包主循环
 * 说明：recv 返回的缓冲区第一个字节就是 IP 首部的第一个字节，
 *       这块数据直接交给 IpParser 解析即可，不需要再做任何偏移。
 * ========================================================================== */
void CaptureWorker::run()
{
    if (m_sock == quintptr(-1))
        return;

    SOCKET s = SOCKET(m_sock);

    // 一个 IP 报文最长 65535 字节，缓冲区按最大值给
    QByteArray buffer(65536, Qt::Uninitialized);

    while (!isInterruptionRequested()) {
        const int n = ::recv(s, buffer.data(), buffer.size(), 0);

        if (n <= 0) {
            const int err = ::WSAGetLastError();
            if (err == WSAETIMEDOUT)        // 只是这段时间没包，继续等
                continue;
            if (isInterruptionRequested())  // 停止时 recv 被打断，正常退出
                break;

            const QString why = socketErrorText(err);
            setAbortReason(why);
            emit captureAborted(why);
            break;
        }

        quint64 seq = 0;
        {
            QMutexLocker lock(&m_mutex);
            seq = m_nextSeq;
        }

        PacketInfo info;
        QString    parseError;
        if (!IpParser::parse(reinterpret_cast<const quint8 *>(buffer.constData()),
                             n,
                             QDateTime::currentMSecsSinceEpoch(),
                             seq, info, &parseError)) {
            // 畸形报文（长度不足、版本不对等）直接丢弃，不计入统计
            continue;
        }

        {
            QMutexLocker lock(&m_mutex);
            ++m_nextSeq;
        }

        pushPacket(std::move(info));
    }

    // 收尾：先关混杂模式再关套接字，网卡回到正常收包状态
    closeCaptureSocket(s);
    m_sock = quintptr(-1);
}

/* 放入缓冲区。缓冲区满时丢弃最老的包，保证界面上看到的永远是最新流量 */
void CaptureWorker::pushPacket(PacketInfo &&info)
{
    QMutexLocker lock(&m_mutex);

    if (m_pending.size() >= kMaxPending) {
        m_pending.removeFirst();
        ++m_dropped;
    }

    m_bytes += info.totalLen;
    ++m_captured;
    m_pending.append(std::move(info));
}

void CaptureWorker::setAbortReason(const QString &reason)
{
    QMutexLocker lock(&m_mutex);
    m_abortReason = reason;
}

void CaptureWorker::stopCapture()
{
    if (!isRunning())
        return;

    requestInterruption();          // 置停止标志，run() 里的循环会检查
    if (!wait(3000)) {              // 最多等 3 秒
        // 极端情况下 recv 卡住，只能强行终止（正常路径不会走到这里）
        terminate();
        wait(500);
    }
}

QVector<PacketInfo> CaptureWorker::takePending(int maxCount, quint64 *droppedOut)
{
    QMutexLocker lock(&m_mutex);

    const int n = qMin(maxCount, m_pending.size());
    QVector<PacketInfo> batch = m_pending.mid(0, n);
    m_pending.remove(0, n);

    if (droppedOut)
        *droppedOut = m_dropped;
    return batch;
}

quint64 CaptureWorker::capturedCount() const
{
    QMutexLocker lock(&m_mutex);
    return m_captured;
}

quint64 CaptureWorker::droppedCount() const
{
    QMutexLocker lock(&m_mutex);
    return m_dropped;
}

quint64 CaptureWorker::capturedBytes() const
{
    QMutexLocker lock(&m_mutex);
    return m_bytes;
}

void CaptureWorker::resetCounters()
{
    QMutexLocker lock(&m_mutex);
    m_captured = 0;
    m_dropped  = 0;
    m_bytes    = 0;
    m_nextSeq  = 1;
}

QString CaptureWorker::abortReason() const
{
    QMutexLocker lock(&m_mutex);
    return m_abortReason;
}
