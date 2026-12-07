#ifndef MAINWINDOW_H
#define MAINWINDOW_H

#include <QMainWindow>
#include <QHash>
#include <QDateTime>

#include "ippacket.h"

class QComboBox;
class QPushButton;
class QCheckBox;
class QLabel;
class QTableWidget;
class QPlainTextEdit;
class QTabWidget;
class QTimer;
class QFile;
class CaptureWorker;

/* ==========================================================================
 * 主窗口：控制栏 + 数据包表格 + 字段详解/统计面板
 * ========================================================================== */
class MainWindow : public QMainWindow
{
    Q_OBJECT

public:
    explicit MainWindow(QWidget *parent = nullptr);
    ~MainWindow() override;

    /* 命令行传入的日志文件路径（对应任务书 "ipparse logfile" 的用法） */
    void setLogFile(const QString &path);

    /* 仅供 --ui-preview 使用：往表格里塞几条示例数据，
     * 方便在没有管理员权限、抓不到包的时候检查界面排版 */
    void previewWithSampleData();

protected:
    void closeEvent(QCloseEvent *event) override;

private slots:
    void onRefreshAdapters();       // 刷新网卡列表
    void onToggleCapture();         // 开始 / 停止
    void onClear();                 // 清空表格与统计
    void onChooseLogFile();         // 选择日志文件
    void onDrainPending();          // 定时器：批量把新包刷进表格
    void onCurrentRowChanged();     // 选中某行，显示字段详解
    void onCaptureAborted(const QString &reason);

private:
    void buildUi();
    void startCapture();
    void stopCapture();
    bool isCapturing() const;

    void appendPacketRow(const PacketInfo &packet);
    void updateStats(int batchCount);
    void refreshControls();
    void openLogFile();
    void closeLogFile();
    void writeLogBatch(const QVector<PacketInfo> &batch);

    QString currentAdapterIp() const;
    bool    passProtocolFilter(quint8 protocol) const;
    void    showRawSocketError(const QString &reason);

    // ---- 控件 ----
    QComboBox      *m_adapterCombo = nullptr;
    QComboBox      *m_filterCombo  = nullptr;
    QPushButton    *m_refreshBtn   = nullptr;
    QPushButton    *m_captureBtn   = nullptr;
    QPushButton    *m_clearBtn     = nullptr;
    QPushButton    *m_logBtn       = nullptr;
    QCheckBox      *m_pauseCheck   = nullptr;
    QLabel         *m_logLabel     = nullptr;
    QTableWidget   *m_table        = nullptr;
    QTabWidget     *m_tabs         = nullptr;
    QPlainTextEdit *m_detailPane   = nullptr;
    QPlainTextEdit *m_statsPane    = nullptr;
    QLabel         *m_statusLabel  = nullptr;

    QTimer         *m_drainTimer   = nullptr;
    CaptureWorker  *m_worker       = nullptr;

    // ---- 日志 ----
    QString  m_logPath;
    QFile   *m_logFile  = nullptr;
    QByteArray m_logBuffer;          // 攒一批再写盘，减少 IO 次数

    // ---- 统计 ----
    quint64 m_totalPackets = 0;
    quint64 m_totalBytes   = 0;
    QHash<quint8, quint64> m_protoCount;
    QDateTime m_startTime;
    qint64    m_lastDrainMs = 0;
    double    m_instantPps  = 0.0;
    quint64   m_lastDropped = 0;

    static constexpr int kMaxTableRows = 3000;   // 表格最多保留的行数
};

#endif // MAINWINDOW_H
