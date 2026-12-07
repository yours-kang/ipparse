#include "mainwindow.h"
#include "captureworker.h"
#include "ipparser.h"

#include <QAbstractItemView>
#include <QApplication>
#include <QCheckBox>
#include <QCloseEvent>
#include <QComboBox>
#include <QDateTime>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QFont>
#include <QFontDatabase>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QHostAddress>
#include <QLabel>
#include <QMessageBox>
#include <QNetworkInterface>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QScrollBar>
#include <QSplitter>
#include <QStatusBar>
#include <QTabWidget>
#include <QTableWidget>
#include <QTimer>
#include <QVBoxLayout>
#include <QVector>

#include <windows.h>
#include <shellapi.h>

namespace {

/* 表格列序号，改列顺序只需要动这里 */
enum Column {
    ColSeq = 0,     // 捕获序号
    ColTime,        // 捕获时间
    ColVersion,     // 版本
    ColHeaderLen,   // 首部长度
    ColTotalLen,    // 总长度
    ColTos,         // 服务类型
    ColIdent,       // 标识
    ColFlags,       // 标志
    ColFragOffset,  // 片偏移
    ColTtl,         // 生存时间
    ColProtocol,    // 上层协议
    ColChecksum,    // 首部校验和
    ColChecksumOk,  // 校验结果
    ColSrcIp,       // 源地址
    ColDstIp,       // 目的地址
    ColDataLen,     // 数据长度
    ColCount
};

/* 按显示宽度补空格，保证等宽字体下中文标签能对齐 */
QString pad(const QString &text, int displayWidth)
{
    int width = 0;
    for (const QChar &c : text)
        width += (c.unicode() < 0x2E80) ? 1 : 2;
    QString out = text;
    while (width++ < displayWidth)
        out += QLatin1Char(' ');
    return out;
}

/* 协议列的显示颜色 */
QColor protocolColor(quint8 protocol)
{
    switch (protocol) {
    case 6:  return QColor(0x15, 0x65, 0xC0);   // TCP 蓝
    case 17: return QColor(0xC0, 0x6A, 0x00);   // UDP 橙
    case 1:  return QColor(0x1B, 0x7F, 0x3B);   // ICMP 绿
    case 2:  return QColor(0x7A, 0x3E, 0xA8);   // IGMP 紫
    case 89: return QColor(0xA8, 0x1E, 0x4B);   // OSPF 红
    default: return QColor(0x50, 0x50, 0x50);
    }
}

/* 编辑框统一用等宽字体 */
QFont monoFont(int pointSize = 10)
{
    QFont f = QFontDatabase::systemFont(QFontDatabase::FixedFont);
    if (f.family().isEmpty())
        f.setFamily(QStringLiteral("Consolas"));
    f.setPointSize(pointSize);
    f.setStyleHint(QFont::Monospace);
    return f;
}

/* 以管理员身份重启自己。
 * 用 ShellExecuteW 的 "runas" 动作，会触发系统的 UAC 提权对话框。 */
void relaunchAsAdministrator()
{
    const QString exe = QCoreApplication::applicationFilePath();
    const QStringList args = QCoreApplication::arguments().mid(1);
    const std::wstring params = args.join(QLatin1Char(' ')).toStdWString();

    ShellExecuteW(nullptr,
                  L"runas",
                  reinterpret_cast<LPCWSTR>(exe.utf16()),
                  params.empty() ? nullptr : params.c_str(),
                  nullptr,
                  SW_SHOWNORMAL);
}

/* 按 PacketInfo 的字段反向生成一段 20 字节首部 + 数据的字节流，
 * 只给界面预览用：让字段详解里的十六进制转储和表格中的字段能对上 */
QByteArray buildPreviewBytes(PacketInfo &p)
{
    QByteArray b(int(p.totalLen), '\0');
    b[0] = char((p.version << 4) | ((p.headerLen / 4) & 0x0F));
    b[1] = char(p.tos);
    b[2] = char(p.totalLen >> 8); b[3] = char(p.totalLen & 0xFF);
    b[4] = char(p.ident >> 8);    b[5] = char(p.ident & 0xFF);
    const quint16 ff = quint16((p.flagDF ? 0x4000 : 0) | (p.flagMF ? 0x2000 : 0) | p.fragOffset);
    b[6] = char(ff >> 8); b[7] = char(ff & 0xFF);
    b[8] = char(p.ttl);
    b[9] = char(p.protocol);
    b[10] = 0; b[11] = 0;                       // 校验和先置 0

    const QStringList srcParts = p.srcIp.split(QLatin1Char('.'));
    const QStringList dstParts = p.dstIp.split(QLatin1Char('.'));
    for (int i = 0; i < 4 && i < srcParts.size(); ++i)
        b[12 + i] = char(srcParts.at(i).toInt());
    for (int i = 0; i < 4 && i < dstParts.size(); ++i)
        b[16 + i] = char(dstParts.at(i).toInt());

    const quint16 sum = IpParser::checksum16(reinterpret_cast<const quint8 *>(b.constData()),
                                             int(p.headerLen));
    b[10] = char(sum >> 8); b[11] = char(sum & 0xFF);
    p.headerChecksum   = sum;
    p.headerChecksumOk = true;

    // 数据部分塞点可读的载荷，纯粹为了十六进制转储好看
    if (p.dataLen >= 8) {
        const int off = int(p.headerLen);
        for (int i = 0; i < p.dataLen && off + i < b.size(); ++i)
            b[off + i] = char((i * 37 + 0x41) & 0xFF);
        if (p.hasIcmp) {
            b[off]     = char(p.icmpType);
            b[off + 1] = char(p.icmpCode);
        }
        if (p.hasPorts) {
            b[off]     = char(p.srcPort >> 8);
            b[off + 1] = char(p.srcPort & 0xFF);
            b[off + 2] = char(p.dstPort >> 8);
            b[off + 3] = char(p.dstPort & 0xFF);
        }
    }

    p.head = b.left(64);
    return b;
}

} // namespace

/* ==========================================================================
 * 构造：界面 + 抓包线程
 * ========================================================================== */
MainWindow::MainWindow(QWidget *parent)
    : QMainWindow(parent)
{
    buildUi();

    m_worker = new CaptureWorker(this);
    connect(m_worker, &CaptureWorker::captureAborted,
            this, &MainWindow::onCaptureAborted);

    m_drainTimer = new QTimer(this);
    m_drainTimer->setInterval(150);          // 150ms 刷一次界面，兼顾实时与流畅
    connect(m_drainTimer, &QTimer::timeout, this, &MainWindow::onDrainPending);

    onRefreshAdapters();
    refreshControls();
}

MainWindow::~MainWindow()
{
    if (m_worker)
        m_worker->stopCapture();
    closeLogFile();
}

/* ==========================================================================
 * 界面搭建
 * ========================================================================== */
void MainWindow::buildUi()
{
    setWindowTitle(QStringLiteral("IP 数据包解析器  ·  ipparse"));
    resize(1380, 880);

    QWidget *central = new QWidget(this);
    QVBoxLayout *rootLay = new QVBoxLayout(central);
    rootLay->setContentsMargins(8, 8, 8, 6);
    rootLay->setSpacing(6);

    // ---------------- 顶部控制栏 ----------------
    QHBoxLayout *bar = new QHBoxLayout;
    bar->setSpacing(6);

    bar->addWidget(new QLabel(QStringLiteral("监听网卡"), central));

    m_adapterCombo = new QComboBox(central);
    m_adapterCombo->setMinimumWidth(300);
    m_adapterCombo->setToolTip(QStringLiteral("原始套接字只能绑定到一块具体网卡，"
                                              "虚拟网卡（如 VMware、VirtualBox）也可以选"));
    bar->addWidget(m_adapterCombo);

    m_refreshBtn = new QPushButton(QStringLiteral("刷新"), central);
    m_refreshBtn->setToolTip(QStringLiteral("重新枚举本机网卡（插拔网线或连上 WiFi 后使用）"));
    connect(m_refreshBtn, &QPushButton::clicked, this, &MainWindow::onRefreshAdapters);
    bar->addWidget(m_refreshBtn);

    m_captureBtn = new QPushButton(QStringLiteral("开始抓包"), central);
    m_captureBtn->setMinimumWidth(96);
    m_captureBtn->setProperty("accent", true);
    connect(m_captureBtn, &QPushButton::clicked, this, &MainWindow::onToggleCapture);
    bar->addWidget(m_captureBtn);

    m_pauseCheck = new QCheckBox(QStringLiteral("暂停显示"), central);
    m_pauseCheck->setToolTip(QStringLiteral("暂停界面刷新，但抓包与统计仍在继续，"
                                             "方便仔细观察某几行"));
    connect(m_pauseCheck, &QCheckBox::toggled, this, [this](bool) { refreshControls(); });
    bar->addWidget(m_pauseCheck);

    m_clearBtn = new QPushButton(QStringLiteral("清空"), central);
    connect(m_clearBtn, &QPushButton::clicked, this, &MainWindow::onClear);
    bar->addWidget(m_clearBtn);

    bar->addSpacing(10);
    bar->addWidget(new QLabel(QStringLiteral("协议过滤"), central));
    m_filterCombo = new QComboBox(central);
    m_filterCombo->addItem(QStringLiteral("全部"), 0);
    m_filterCombo->addItem(QStringLiteral("TCP"), 6);
    m_filterCombo->addItem(QStringLiteral("UDP"), 17);
    m_filterCombo->addItem(QStringLiteral("ICMP"), 1);
    m_filterCombo->addItem(QStringLiteral("IGMP"), 2);
    m_filterCombo->addItem(QStringLiteral("IPv6(封装)"), 41);
    m_filterCombo->addItem(QStringLiteral("OSPF"), 89);
    m_filterCombo->addItem(QStringLiteral("其他"), -1);
    bar->addWidget(m_filterCombo);

    bar->addSpacing(10);
    m_logBtn = new QPushButton(QStringLiteral("日志文件…"), central);
    connect(m_logBtn, &QPushButton::clicked, this, &MainWindow::onChooseLogFile);
    bar->addWidget(m_logBtn);

    m_logLabel = new QLabel(central);
    m_logLabel->setStyleSheet(QStringLiteral("color:#666;"));
    m_logLabel->setText(QStringLiteral("（未选择，默认写入程序目录 ipparse.log）"));
    bar->addWidget(m_logLabel, 1);

    rootLay->addLayout(bar);

    // ---------------- 主体：表格 + 下方面板 ----------------
    m_table = new QTableWidget(0, ColCount, central);
    m_table->setHorizontalHeaderLabels({
        QStringLiteral("序号"),     QStringLiteral("时间"),
        QStringLiteral("版本"),     QStringLiteral("首部长度"),
        QStringLiteral("总长度"),   QStringLiteral("服务类型"),
        QStringLiteral("标识"),     QStringLiteral("标志"),
        QStringLiteral("片偏移"),   QStringLiteral("TTL"),
        QStringLiteral("协议"),     QStringLiteral("首部校验和"),
        QStringLiteral("校验"),     QStringLiteral("源地址"),
        QStringLiteral("目的地址"), QStringLiteral("数据长度"),
    });
    m_table->verticalHeader()->setVisible(false);          // 行号没用，省空间
    m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_table->setSelectionMode(QAbstractItemView::SingleSelection);
    m_table->setAlternatingRowColors(true);
    m_table->setWordWrap(false);
    m_table->setShowGrid(false);
    m_table->setFont(monoFont(9));
    m_table->horizontalHeader()->setHighlightSections(false);
    m_table->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
    m_table->horizontalHeader()->setStretchLastSection(true);
    m_table->verticalHeader()->setDefaultSectionSize(22);

    const int widths[] = { 56, 100, 46, 74, 70, 104, 76, 78, 70, 50, 80, 108, 74, 128, 128, 74 };
    for (int i = 0; i < ColCount; ++i)
        m_table->setColumnWidth(i, widths[i]);

    // 双击/选中某行时显示字段详解
    connect(m_table, &QTableWidget::itemSelectionChanged,
            this, &MainWindow::onCurrentRowChanged);

    // ---------------- 下方两个页签 ----------------
    m_tabs = new QTabWidget(central);

    m_detailPane = new QPlainTextEdit(central);
    m_detailPane->setReadOnly(true);
    m_detailPane->setFont(monoFont(10));
    m_detailPane->setPlaceholderText(QStringLiteral("在表格中选中一行，这里会显示该包的完整字段明细"));
    m_tabs->addTab(m_detailPane, QStringLiteral("字段详解"));

    m_statsPane = new QPlainTextEdit(central);
    m_statsPane->setReadOnly(true);
    m_statsPane->setFont(monoFont(10));
    m_tabs->addTab(m_statsPane, QStringLiteral("统计"));

    QSplitter *splitter = new QSplitter(Qt::Vertical, central);
    splitter->addWidget(m_table);
    splitter->addWidget(m_tabs);
    splitter->setStretchFactor(0, 4);
    splitter->setStretchFactor(1, 2);
    splitter->setSizes({ 470, 330 });
    rootLay->addWidget(splitter, 1);

    setCentralWidget(central);

    // ---------------- 状态栏 ----------------
    m_statusLabel = new QLabel(QStringLiteral("就绪"), this);
    statusBar()->addWidget(m_statusLabel, 1);
    statusBar()->addPermanentWidget(new QLabel(QStringLiteral("提示：原始套接字需要管理员权限"), this));

    setStyleSheet(QStringLiteral(
        "QPushButton { padding:4px 10px; }"
        "QPushButton[accent=\"true\"] { font-weight:bold; }"
        "QComboBox { padding:2px 4px; }"
    ));
}

/* ==========================================================================
 * 枚举本机网卡（只取已启用、非环回、有 IPv4 地址的）
 * ========================================================================== */
void MainWindow::onRefreshAdapters()
{
    const QString previous = m_adapterCombo->currentData().toString();

    m_adapterCombo->clear();
    for (const QNetworkInterface &iface : QNetworkInterface::allInterfaces()) {
        const auto flags = iface.flags();
        if (!(flags & QNetworkInterface::IsUp))
            continue;
        if (flags & QNetworkInterface::IsLoopBack)
            continue;

        for (const QNetworkAddressEntry &entry : iface.addressEntries()) {
            if (entry.ip().protocol() != QAbstractSocket::IPv4Protocol)
                continue;

            // 显示名 + IP 一起放进条目里，方便区分有线/无线/虚拟网卡
            const QString label = QStringLiteral("%1  —  %2")
                                      .arg(QStringLiteral("%1").arg(iface.humanReadableName()),
                                           entry.ip().toString());
            m_adapterCombo->addItem(label, entry.ip().toString());
        }
    }

    if (m_adapterCombo->count() == 0) {
        m_adapterCombo->addItem(QStringLiteral("未找到可用网卡"), QString());
        m_statusLabel->setText(QStringLiteral("没有可用网卡：请确认已联网，或点击“刷新”重试"));
    } else {
        // 尽量保持用户原来的选择
        const int idx = m_adapterCombo->findData(previous);
        if (idx >= 0)
            m_adapterCombo->setCurrentIndex(idx);
    }

    refreshControls();
}

QString MainWindow::currentAdapterIp() const
{
    return m_adapterCombo->currentData().toString();
}

/* ==========================================================================
 * 开始 / 停止
 * ========================================================================== */
bool MainWindow::isCapturing() const
{
    return m_worker && m_worker->isRunning();
}

void MainWindow::onToggleCapture()
{
    if (isCapturing())
        stopCapture();
    else
        startCapture();
}

void MainWindow::startCapture()
{
    const QString ip = currentAdapterIp();
    if (ip.isEmpty()) {
        QMessageBox::warning(this, QStringLiteral("无法开始"),
                             QStringLiteral("请先选择一块有 IPv4 地址的网卡。"));
        return;
    }

    // 打开日志文件（没指定就写到程序目录下的 ipparse.log，满足任务书"写日志"的要求）
    openLogFile();

    QString error;
    if (!m_worker->prepare(ip, &error)) {
        closeLogFile();
        showRawSocketError(error);
        return;
    }

    m_startTime    = QDateTime::currentDateTime();
    m_totalPackets = 0;
    m_totalBytes   = 0;
    m_protoCount.clear();
    m_lastDrainMs  = 0;
    m_instantPps   = 0.0;
    m_lastDropped  = 0;

    m_worker->start();
    m_drainTimer->start();

    m_statusLabel->setText(QStringLiteral("正在抓包：%1（混杂模式已开启）").arg(ip));
    refreshControls();
}

void MainWindow::stopCapture()
{
    if (!m_worker)
        return;

    m_drainTimer->stop();
    m_worker->stopCapture();

    // 把缓冲区里最后剩下的包也刷出来，避免丢掉尾部数据
    onDrainPending();
    closeLogFile();

    m_statusLabel->setText(QStringLiteral("已停止。共捕获 %1 个包").arg(m_totalPackets));
    refreshControls();
}

void MainWindow::onCaptureAborted(const QString &reason)
{
    m_drainTimer->stop();
    if (m_worker)
        m_worker->stopCapture();
    closeLogFile();

    m_statusLabel->setText(QStringLiteral("抓包异常终止：%1").arg(reason));
    refreshControls();

    QMessageBox::warning(this, QStringLiteral("抓包中断"), reason);
}

/* ==========================================================================
 * 权限不足的专门提示：给一个"以管理员身份重启"的按钮，免得用户自己去找
 * ========================================================================== */
void MainWindow::showRawSocketError(const QString &reason)
{
    QMessageBox box(this);
    box.setIcon(QMessageBox::Critical);
    box.setWindowTitle(QStringLiteral("无法开始抓包"));
    box.setText(reason);

    if (reason.contains(QStringLiteral("10013"))) {
        box.setInformativeText(QStringLiteral(
            "原始套接字（SOCK_RAW）只有管理员才能创建，这是 Windows 的安全限制。\n"
            "点击下面的按钮，系统会弹出 UAC 对话框，确认后程序将以管理员身份重新启动。"));
        QPushButton *relaunchBtn = box.addButton(QStringLiteral("以管理员身份重启"),
                                                 QMessageBox::AcceptRole);
        box.addButton(QStringLiteral("取消"), QMessageBox::RejectRole);
        box.exec();
        if (box.clickedButton() == relaunchBtn) {
            relaunchAsAdministrator();
            QApplication::quit();       // 关掉当前这个普通权限的实例
        }
    } else {
        box.exec();
    }
}

/* ==========================================================================
 * 定时器：把抓包线程攒下的包批量刷到界面
 * ========================================================================== */
void MainWindow::onDrainPending()
{
    if (!m_worker)
        return;

    quint64 dropped = 0;
    const QVector<PacketInfo> batch = m_worker->takePending(800, &dropped);
    if (batch.isEmpty())
        return;

    // 判断用户是否停在表格底部：只有停底部时才自动滚屏，
    // 否则用户往上翻看时会被强迫拉回最新一行，很难受
    QScrollBar *vbar = m_table->verticalScrollBar();
    const bool atBottom = vbar->value() >= vbar->maximum() - 4;

    const int batchCount = batch.size();

    // 统计永远按全部包算，不受"协议过滤"和"暂停显示"影响
    for (const PacketInfo &p : batch) {
        ++m_totalPackets;
        m_totalBytes += p.totalLen;
        ++m_protoCount[p.protocol];
    }

    if (!m_pauseCheck->isChecked()) {
        m_table->setUpdatesEnabled(false);      // 批量插入时先冻结重绘，速度快很多
        for (const PacketInfo &p : batch) {
            if (passProtocolFilter(p.protocol))
                appendPacketRow(p);
        }
        m_table->setUpdatesEnabled(true);
        if (atBottom)
            m_table->scrollToBottom();
    }

    writeLogBatch(batch);
    updateStats(batchCount);

    if (dropped > m_lastDropped) {              // 有缓冲丢弃，提示一下
        m_lastDropped = dropped;
        m_statusLabel->setText(QStringLiteral("正在抓包……（注意：因界面刷新跟不上，"
                                              "已丢弃 %1 个旧包）").arg(dropped));
    }
}

bool MainWindow::passProtocolFilter(quint8 protocol) const
{
    const int filter = m_filterCombo->currentData().toInt();
    if (filter == 0)
        return true;            // 全部

    if (filter == -1) {         // 其他：不在已知列表里的协议
        switch (protocol) {
        case 1: case 2: case 6: case 17: case 41: case 89:
            return false;
        default:
            return true;
        }
    }
    return int(protocol) == filter;
}

/* ==========================================================================
 * 向表格追加一行
 * ========================================================================== */
void MainWindow::appendPacketRow(const PacketInfo &p)
{
    // 行数封顶，超出就把最早的一行删掉，防止表格无限膨胀拖垮内存
    if (m_table->rowCount() >= kMaxTableRows)
        m_table->removeRow(0);

    const int row = m_table->rowCount();
    m_table->insertRow(row);

    auto makeCell = [this, row](int col, const QString &text,
                                Qt::Alignment align = Qt::AlignLeft | Qt::AlignVCenter) {
        QTableWidgetItem *item = new QTableWidgetItem(text);
        item->setFlags(Qt::ItemIsEnabled | Qt::ItemIsSelectable);
        item->setTextAlignment(align);
        m_table->setItem(row, col, item);
        return item;
    };

    const Qt::Alignment center = Qt::AlignCenter;

    makeCell(ColSeq,        QString::number(p.seq), center);
    makeCell(ColTime,       QDateTime::fromMSecsSinceEpoch(p.timeMs)
                                .toString(QStringLiteral("HH:mm:ss.zzz")), center);
    makeCell(ColVersion,    QString::number(p.version), center);
    makeCell(ColHeaderLen,  QStringLiteral("%1 B").arg(int(p.headerLen)), center);
    makeCell(ColTotalLen,   QString::number(p.totalLen), center);
    makeCell(ColTos,        ipTosShort(p.tos), center);
    makeCell(ColIdent,      QString::asprintf("0x%04X", unsigned(p.ident)), center);
    makeCell(ColFlags,      ipFlagShort(p.flagDF, p.flagMF), center);
    makeCell(ColFragOffset, QString::number(p.fragOffset), center);
    makeCell(ColTtl,        QString::number(p.ttl), center);

    // 协议格按协议类型着色，一眼能分出 TCP / UDP / ICMP
    QTableWidgetItem *protoItem = makeCell(ColProtocol, ipProtocolLabel(p.protocol));
    protoItem->setForeground(protocolColor(p.protocol));
    QFont bold = protoItem->font();
    bold.setBold(true);
    protoItem->setFont(bold);

    makeCell(ColChecksum,   QString::asprintf("0x%04X", unsigned(p.headerChecksum)), center);

    QTableWidgetItem *okItem = makeCell(ColChecksumOk,
                                        p.headerChecksumSkipped ? QStringLiteral("未计算")
                                                                : (p.headerChecksumOk ? QStringLiteral("正确")
                                                                                      : QStringLiteral("错误")),
                                        center);
    // 三种状态三种颜色：正确=绿，错误=红，未计算=灰（网卡卸载，不算错）
    okItem->setForeground(p.headerChecksumSkipped ? QColor(0x7A, 0x7A, 0x7A)
                                                  : (p.headerChecksumOk ? QColor(0x1B, 0x7F, 0x3B)
                                                                        : QColor(0xC6, 0x28, 0x28)));

    makeCell(ColSrcIp,      p.srcIp);
    makeCell(ColDstIp,      p.dstIp);
    makeCell(ColDataLen,    QString::number(p.dataLen), center);

    // ICMP 包整行淡绿底，演示时很好找
    if (p.protocol == 1) {
        const QColor tint(0xE8, 0xF7, 0xEC);
        for (int c = 0; c < ColCount; ++c)
            if (QTableWidgetItem *it = m_table->item(row, c))
                if (c != ColProtocol)
                    it->setBackground(tint);
    }

    // 把整个 PacketInfo 存进第 0 列，选中该行时用来生成字段详解
    if (QTableWidgetItem *seqItem = m_table->item(row, ColSeq))
        seqItem->setData(Qt::UserRole, QVariant::fromValue(p));
}

/* ==========================================================================
 * 选中行 → 字段详解
 * ========================================================================== */
void MainWindow::onCurrentRowChanged()
{
    const int row = m_table->currentRow();
    if (row < 0)
        return;

    QTableWidgetItem *item = m_table->item(row, ColSeq);
    if (!item)
        return;

    const PacketInfo p = item->data(Qt::UserRole).value<PacketInfo>();
    m_detailPane->setPlainText(IpParser::describe(p));
}

/* ==========================================================================
 * 统计面板
 * ========================================================================== */
void MainWindow::updateStats(int batchCount)
{
    const qint64 nowMs = QDateTime::currentMSecsSinceEpoch();
    const double elapsedSec = qMax(0.001, (nowMs - m_startTime.toMSecsSinceEpoch()) / 1000.0);

    // 瞬时速率做一点平滑，避免数字乱跳
    const double dtSec = (m_lastDrainMs > 0) ? (nowMs - m_lastDrainMs) / 1000.0 : 0.0;
    if (dtSec > 0.0011)
        m_instantPps = m_instantPps * 0.7 + (batchCount / dtSec) * 0.3;
    m_lastDrainMs = nowMs;

    const double avgLen = (m_totalPackets > 0)
                              ? double(m_totalBytes) / double(m_totalPackets) : 0.0;
    const double avgPps = m_totalPackets / elapsedSec;

    QString text;
    text += QStringLiteral("── 抓包统计 ──────────────────────────\n");
    text += pad(QStringLiteral("开始时间"), 11)
          + m_startTime.toString(QStringLiteral("yyyy-MM-dd HH:mm:ss")) + QLatin1Char('\n');
    text += pad(QStringLiteral("运行时长"), 11)
          + QDateTime::fromMSecsSinceEpoch(nowMs - m_startTime.toMSecsSinceEpoch())
                .toUTC().toString(QStringLiteral("HH:mm:ss")) + QLatin1Char('\n');
    text += pad(QStringLiteral("总包数"), 11)
          + QString::number(m_totalPackets) + QLatin1Char('\n');
    text += pad(QStringLiteral("累计字节"), 11)
          + QString::number(double(m_totalBytes) / 1024.0, 'f', 1) + QStringLiteral(" KB") + QLatin1Char('\n');
    text += pad(QStringLiteral("平均包长"), 11)
          + QString::number(avgLen, 'f', 1) + QStringLiteral(" 字节") + QLatin1Char('\n');
    text += pad(QStringLiteral("速率"), 11)
          + QStringLiteral("平均 %1 包/秒，瞬时 %2 包/秒")
                .arg(QString::number(avgPps, 'f', 1), QString::number(m_instantPps, 'f', 1))
          + QLatin1Char('\n');
    text += pad(QStringLiteral("缓冲丢弃"), 11)
          + QString::number(m_lastDropped) + QLatin1Char('\n');

    text += QLatin1Char('\n');
    text += QStringLiteral("── 协议分布 ──────────────────────────\n");

    // 按协议号从大到小排，未知协议归到"其他"
    QHash<quint8, quint64> shown = m_protoCount;
    quint64 other = 0;
    for (auto it = shown.begin(); it != shown.end(); ) {
        switch (it.key()) {
        case 1: case 2: case 6: case 17: case 41: case 89:
            ++it;
            break;
        default:
            other += it.value();
            it = shown.erase(it);
            break;
        }
    }

    const quint8 order[] = { 6, 17, 1, 2, 41, 89 };   // 依次列出常见协议
    const double total = qMax<quint64>(1, m_totalPackets);

    text += pad(QStringLiteral("协议"), 10)
          + QStringLiteral("包数").rightJustified(9)
          + QStringLiteral("占比").rightJustified(10) + QLatin1Char('\n');

    for (quint8 proto : order) {
        const quint64 cnt = shown.value(proto, 0);
        text += pad(ipProtocolLabel(proto), 10)
              + QString::number(cnt).rightJustified(9)
              + (QString::number(cnt * 100.0 / total, 'f', 1) + QStringLiteral("%")).rightJustified(10)
              + QLatin1Char('\n');
    }
    text += pad(QStringLiteral("其他"), 10)
          + QString::number(other).rightJustified(9)
          + (QString::number(other * 100.0 / total, 'f', 1) + QStringLiteral("%")).rightJustified(10)
          + QLatin1Char('\n');

    m_statsPane->setPlainText(text);
}

/* ==========================================================================
 * 日志文件
 * ========================================================================== */
void MainWindow::setLogFile(const QString &path)
{
    m_logPath = path;
    m_logLabel->setText(path);
    m_logLabel->setToolTip(path);
}

void MainWindow::onChooseLogFile()
{
    const QString start = m_logPath.isEmpty()
                              ? QCoreApplication::applicationDirPath()
                              : QFileInfo(m_logPath).absolutePath();
    const QString path = QFileDialog::getSaveFileName(
        this, QStringLiteral("选择日志文件"), start,
        QStringLiteral("日志文件 (*.log);;文本文件 (*.txt);;所有文件 (*.*)"));

    if (path.isEmpty())
        return;

    setLogFile(path);
    if (isCapturing())               // 抓包途中换文件，直接切过去
        openLogFile();
}

void MainWindow::openLogFile()
{
    closeLogFile();

    if (m_logPath.isEmpty())
        m_logPath = QCoreApplication::applicationDirPath() + QStringLiteral("/ipparse.log");

    m_logFile = new QFile(m_logPath, this);
    if (!m_logFile->open(QIODevice::WriteOnly | QIODevice::Truncate | QIODevice::Text)) {
        m_statusLabel->setText(QStringLiteral("日志文件打开失败：%1（本次不写日志）")
                                   .arg(m_logFile->errorString()));
        delete m_logFile;
        m_logFile = nullptr;
        return;
    }

    m_logLabel->setText(m_logPath);
    m_logLabel->setToolTip(m_logPath);

    // 表头：说明每列含义，方便直接交给老师看
    QByteArray header;
    header += "# ipparse 抓包日志\n";
    header += "# 开始时间: " + QDateTime::currentDateTime()
                                     .toString(QStringLiteral("yyyy-MM-dd HH:mm:ss"))
                                     .toUtf8() + "\n";
    header += "# 网卡地址: " + currentAdapterIp().toUtf8() + "\n";
    header += "# 字段: 时间 | 序号 | 版本 | 首部长度 | 服务类型 | 总长度 | 标识 | 标志 | 片偏移 | "
              "TTL | 协议 | 首部校验和(是否正确) | 源地址 | 目的地址 | 数据长度\n";
    header += "# ------------------------------------------------------------\n";
    m_logFile->write(header);
    m_logFile->flush();
}

void MainWindow::closeLogFile()
{
    if (!m_logFile)
        return;

    if (!m_logBuffer.isEmpty()) {
        m_logFile->write(m_logBuffer);
        m_logBuffer.clear();
    }
    m_logFile->close();
    delete m_logFile;
    m_logFile = nullptr;
}

void MainWindow::writeLogBatch(const QVector<PacketInfo> &batch)
{
    if (!m_logFile)
        return;

    // 先攒在内存里，攒够一批或定时器来了一次再落盘，减少系统调用
    for (const PacketInfo &p : batch) {
        m_logBuffer += IpParser::toLogLine(p).toUtf8();
        m_logBuffer += '\n';
    }

    m_logFile->write(m_logBuffer);
    m_logFile->flush();
    m_logBuffer.clear();
}

/* ==========================================================================
 * 界面状态随抓包状态变化
 * ========================================================================== */
void MainWindow::refreshControls()
{
    const bool capturing = isCapturing();

    m_captureBtn->setText(capturing ? QStringLiteral("停止抓包") : QStringLiteral("开始抓包"));
    m_adapterCombo->setEnabled(!capturing);
    m_refreshBtn->setEnabled(!capturing);
    m_logBtn->setEnabled(!capturing);
    m_pauseCheck->setEnabled(capturing);
}

void MainWindow::onClear()
{
    m_table->setRowCount(0);
    m_detailPane->clear();

    m_totalPackets = 0;
    m_totalBytes   = 0;
    m_protoCount.clear();
    m_lastDropped  = 0;
    m_lastDrainMs  = 0;
    m_instantPps   = 0.0;
    if (m_startTime.isValid())
        m_startTime = QDateTime::currentDateTime();

    updateStats(0);
    m_statusLabel->setText(isCapturing() ? QStringLiteral("表已清空，继续抓包中……")
                                         : QStringLiteral("就绪"));
}

void MainWindow::closeEvent(QCloseEvent *event)
{
    if (isCapturing())
        stopCapture();
    closeLogFile();
    event->accept();
}

/* ==========================================================================
 * 界面预览用的示例数据：只在 --ui-preview 模式下调用
 * ========================================================================== */
void MainWindow::previewWithSampleData()
{
    struct Spec {
        quint8  proto;
        QString src, dst;
        quint16 sport, dport;
        quint16 total;        // 总长度
        quint16 ident;
        quint8  ttl;
        bool    df, mf;
        quint16 frag;
        quint8  icmpType;
    };

    const Spec specs[] = {
        { 6,  QStringLiteral("192.168.1.16"),  QStringLiteral("93.184.216.34"), 50123, 443,  1500, 0x1A2B, 64, true,  false, 0,   0 },
        { 6,  QStringLiteral("93.184.216.34"), QStringLiteral("192.168.1.16"),  443,   50123, 66,  0x9C11, 64, false, false, 0,   0 },
        { 17, QStringLiteral("192.168.1.16"),  QStringLiteral("223.5.5.5"),     53211, 53,    74,  0x4E20, 128, false, false, 0,   0 },
        { 1,  QStringLiteral("192.168.1.16"),  QStringLiteral("8.8.8.8"),       0,     0,     84,  0x7531, 64, true,  false, 0,   8 },
        { 1,  QStringLiteral("8.8.8.8"),       QStringLiteral("192.168.1.16"),  0,     0,     84,  0x0012, 51, false, false, 0,   0 },
        { 17, QStringLiteral("192.168.1.16"),  QStringLiteral("224.0.0.251"),   5353,  5353,  89,  0x2B7C, 255, false, false, 0,   0 },
        { 6,  QStringLiteral("203.0.113.7"),   QStringLiteral("192.168.1.16"),  51234, 22,    120, 0x6421, 64, true,  false, 0,   0 },
        { 6,  QStringLiteral("203.0.113.7"),   QStringLiteral("192.168.1.16"),  51234, 22,    328, 0x6421, 64, false, true,  23,  0 },
        { 2,  QStringLiteral("192.168.1.16"),  QStringLiteral("224.0.0.1"),     0,     0,     46,  0x0A0B, 1,   false, false, 0,   0 },
    };

    const qint64 baseMs = QDateTime::currentMSecsSinceEpoch() - 8000;

    m_startTime = QDateTime::currentDateTime().addSecs(-8);
    int index = 0;

    for (const Spec &s : specs) {
        PacketInfo p;
        p.seq         = quint64(++index);
        p.timeMs      = baseMs + index * 900;
        p.version     = 4;
        p.headerLen   = 20;
        p.tos         = 0;
        p.totalLen    = s.total;
        p.ident       = s.ident;
        p.flagDF      = s.df;
        p.flagMF      = s.mf;
        p.fragOffset  = s.frag;
        p.ttl         = s.ttl;
        p.protocol    = s.proto;
        p.srcIp       = s.src;
        p.dstIp       = s.dst;
        p.dataLen     = quint16(s.total - 20);

        if (s.proto == 6 || s.proto == 17) {
            p.hasPorts = true;
            p.srcPort  = s.sport;
            p.dstPort  = s.dport;
        }
        if (s.proto == 1) {
            p.hasIcmp    = true;
            p.icmpType   = s.icmpType;
            p.icmpCode   = 0;
            p.icmpChecksum = 0x6B4D;
            p.icmpChecksumOk = true;
        }

        buildPreviewBytes(p);          // 同时算出首部校验和并生成十六进制转储
        appendPacketRow(p);

        ++m_totalPackets;
        m_totalBytes += p.totalLen;
        ++m_protoCount[p.protocol];
    }

    updateStats(int(sizeof(specs) / sizeof(specs[0])));

    // 选中 ICMP 那一行，让"字段详解"面板显示 ICMP 段
    m_table->selectRow(3);
    m_statusLabel->setText(QStringLiteral("界面预览：示例数据（未实际抓包）"));
}
