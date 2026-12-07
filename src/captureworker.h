#ifndef CAPTUREWORKER_H
#define CAPTUREWORKER_H

#include <QThread>
#include <QMutex>
#include <QVector>
#include <QString>

#include "ippacket.h"

/* ==========================================================================
 * 抓包工作线程
 *
 * 设计要点（答辩常问）：
 * 1. 套接字在 GUI 线程里用 prepare() 打开，这样"权限不足"之类的错误可以
 *    立刻同步返回，直接弹窗提示；真正的收包循环放在 run() 里执行。
 * 2. 网卡每秒可能产生上千个包，如果每收到一个就发一次信号，界面线程会被
 *    信号排队压垮。所以这里用一块带互斥锁的缓冲区攒着，由界面上的定时器
 *    每 150ms 批量取走，既保证实时性又不卡界面。
 * 3. 缓冲区有上限，界面来不及消费时丢弃最老的包并计数，避免内存无限增长。
 * ========================================================================== */
class CaptureWorker : public QThread
{
    Q_OBJECT

public:
    explicit CaptureWorker(QObject *parent = nullptr);
    ~CaptureWorker() override;

    /* 打开原始套接字、绑定到指定网卡地址、开启混杂模式。
     * 成功返回 true；失败返回 false 并把原因写进 error。必须在 GUI 线程调用。 */
    bool prepare(const QString &adapterIp, QString *error);

    /* 请求停止并等待线程退出 */
    void stopCapture();

    /* 取走缓冲区里最多 maxCount 个包（线程安全，GUI 线程定时调用） */
    QVector<PacketInfo> takePending(int maxCount, quint64 *droppedOut = nullptr);

    /* 累计统计（线程安全） */
    quint64 capturedCount() const;
    quint64 droppedCount() const;
    quint64 capturedBytes() const;
    void resetCounters();

    /* 运行期异常退出原因，空字符串表示正常 */
    QString abortReason() const;

signals:
    /* 运行中出错（例如网卡被禁用），参数是给用户看的原因 */
    void captureAborted(const QString &reason);

protected:
    void run() override;

private:
    void pushPacket(PacketInfo &&info);
    void setAbortReason(const QString &reason);

    mutable QMutex  m_mutex;
    QVector<PacketInfo> m_pending;      // 待界面取走的包
    quint64 m_captured     = 0;         // 累计解析成功的包数
    quint64 m_dropped      = 0;         // 因缓冲满被丢弃的包数
    quint64 m_bytes        = 0;         // 累计字节数（按报文声明的总长度累加）
    quint64 m_nextSeq      = 1;         // 下一个捕获序号
    QString m_abortReason;

    quintptr m_sock = quintptr(-1);     // SOCKET 句柄，-1 表示未打开
    QString  m_adapterIp;
};

#endif // CAPTUREWORKER_H
