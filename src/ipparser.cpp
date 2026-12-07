#include "ipparser.h"

#include <QDateTime>
#include <QStringList>
#include <QtEndian>

#include <algorithm>
#include <cstring>

namespace {

/* 按"显示宽度"左对齐补空格。
 * 中文在等宽字体里占两列，直接用 QString::arg 的 fieldWidth 会对不齐。 */
QString padLabel(const QString &text, int displayWidth)
{
    int width = 0;
    for (const QChar &c : text)
        width += (c.unicode() < 0x2E80) ? 1 : 2;   // 中日韩字符按 2 列计
    QString out = text;
    while (width++ < displayWidth)
        out += QLatin1Char(' ');
    return out;
}

QString hex4(quint16 v)
{
    return QString::asprintf("0x%04X", unsigned(v));
}

QString hex2(quint8 v)
{
    return QString::asprintf("0x%02X", unsigned(v));
}

} // namespace

/* ==========================================================================
 * 解析主流程
 *
 * 步骤：
 *   1. 长度检查，至少要有 20 字节首部
 *   2. 按结构体取出 20 字节定长首部
 *   3. 从 verIhl 一个字节里拆出版本号和首部长度
 *   4. 逐字段做大端转换
 *   5. 验证首部校验和
 *   6. 若上层是 ICMP，再解析并验证 ICMP 校验和
 * ========================================================================== */
bool IpParser::parse(const quint8 *data, int size, qint64 timeMs, quint64 seq,
                     PacketInfo &out, QString *error)
{
    out = PacketInfo();

    auto fail = [error](const QString &why) {
        if (error)
            *error = why;
        return false;
    };

    // ---- 1. 长度检查 ----
    if (data == nullptr || size < 20)
        return fail(QStringLiteral("报文不足 20 字节，拿不到完整的 IP 首部"));

    // ---- 2. 取出 20 字节定长首部 ----
    IpHeaderRaw h{};
    std::memcpy(&h, data, sizeof(h));

    // ---- 3. 拆版本号与首部长度（同一个字节的高低半字节）----
    const quint8  version   = quint8(h.verIhl >> 4);
    const quint8  ihlWords  = quint8(h.verIhl & 0x0F);   // 单位：4 字节
    if (version != 4)
        return fail(QStringLiteral("版本号为 %1，不是 IPv4 报文").arg(int(version)));
    if (ihlWords < 5)
        return fail(QStringLiteral("首部长度字段为 %1，小于最小值 5（即 20 字节）")
                        .arg(int(ihlWords)));

    const quint8 headerLen = quint8(ihlWords * 4);       // 20 ~ 60 字节
    const quint16 totalLen = qFromBigEndian<quint16>(h.totalLen);

    if (totalLen < headerLen)
        return fail(QStringLiteral("总长度(%1) 小于首部长度(%2)，报文畸形")
                        .arg(totalLen).arg(int(headerLen)));

    // 抓到的字节可能少于报文声明长度（网卡丢包或缓冲不足），这里只做标记，不判失败
    const bool truncated = (int(totalLen) > size) || (int(headerLen) > size);

    out.seq    = seq;
    out.timeMs = timeMs;

    // ---- 4. 逐字段转换 ----
    out.version   = version;
    out.headerLen = headerLen;
    out.tos       = h.tos;
    out.totalLen  = totalLen;
    out.ident     = qFromBigEndian<quint16>(h.ident);

    // 标志 + 片偏移共用一个 16 位字段：高 3 位是标志，低 13 位是偏移
    const quint16 flagsFrag = qFromBigEndian<quint16>(h.flagsFrag);
    out.flagDF     = (flagsFrag & 0x4000) != 0;   // bit14：DF 不分片
    out.flagMF     = (flagsFrag & 0x2000) != 0;   // bit13：MF 还有分片
    out.fragOffset = quint16(flagsFrag & 0x1FFF); // bit12-0

    out.ttl              = h.ttl;
    out.protocol         = h.protocol;
    out.headerChecksum   = qFromBigEndian<quint16>(h.checksum);
    out.dataLen          = quint16(totalLen - headerLen);
    out.truncated        = truncated;

    // 地址：报文按大端存放，qFromBigEndian 之后最高字节就是第一段
    const quint32 srcBe = qFromBigEndian<quint32>(h.srcIp);
    const quint32 dstBe = qFromBigEndian<quint32>(h.dstIp);
    out.srcIp = QString::asprintf("%u.%u.%u.%u",
                                  (srcBe >> 24) & 0xFFu, (srcBe >> 16) & 0xFFu,
                                  (srcBe >> 8) & 0xFFu,  srcBe & 0xFFu);
    out.dstIp = QString::asprintf("%u.%u.%u.%u",
                                  (dstBe >> 24) & 0xFFu, (dstBe >> 16) & 0xFFu,
                                  (dstBe >> 8) & 0xFFu,  dstBe & 0xFFu);

    // ---- 5. 验证首部校验和 ----
    // 对"含校验和字段的整段首部"求和，结果为 0 说明原校验和正确。
    //
    // 例外：本机发出的报文经过"校验和卸载"（Checksum Offload），协议栈把
    // 校验和字段留成 0x0000 交给网卡去算，我们抓到的就是这份"尚未填写"的报文。
    // 这种包直接用 0 参与验证必然算不平，会被误判成"报文损坏"，
    // 所以这里先识别出来单独标记，界面上显示"未计算"，不当作错误。
    if (int(headerLen) <= size) {
        if (out.headerChecksum == 0x0000)
            out.headerChecksumSkipped = true;
        else
            out.headerChecksumOk = (checksum16(data, int(headerLen)) == 0);
    }

    // 报文前 64 字节留存，供详情面板做十六进制转储
    const int headBytes = std::min(size, 64);
    out.head = QByteArray(reinterpret_cast<const char *>(data), headBytes);

    // ---- 6. ICMP / TCP / UDP 的附加解析 ----
    const int availPayload =
        std::min(int(totalLen), size) - int(headerLen);   // 实际可用的数据字节数

    if (out.protocol == 1 && availPayload >= 8) {         // ICMP
        const quint8 *icmp = data + headerLen;
        out.hasIcmp        = true;
        out.icmpType       = icmp[0];
        out.icmpCode       = icmp[1];
        out.icmpChecksum   = quint16((quint16(icmp[2]) << 8) | quint16(icmp[3]));
        // ICMP 校验和覆盖整条 ICMP 报文（首部 + 数据），不含 IP 首部。
        // 与 IP 首部同理，本机发出的 ICMP 也可能被网卡卸载成 0x0000。
        if (out.icmpChecksum == 0x0000)
            out.icmpChecksumSkipped = true;
        else
            out.icmpChecksumOk = (checksum16(icmp, availPayload) == 0);
    } else if ((out.protocol == 6 || out.protocol == 17) && availPayload >= 4) {
        const quint8 *l4 = data + headerLen;              // 传输层首部前 4 字节是两个端口
        out.hasPorts = true;
        out.srcPort  = quint16((quint16(l4[0]) << 8) | quint16(l4[1]));
        out.dstPort  = quint16((quint16(l4[2]) << 8) | quint16(l4[3]));
    }

    return true;
}

/* ==========================================================================
 * 16 位反码求和校验和（RFC 1071）
 *
 * 做法：把数据按 16 位一组累加，累加过程中产生的进位不断回卷到低位，
 *       最后把结果按位取反。
 * 特点：把校验和字段本身也算进去时，正确报文的结果必然为 0。
 * ========================================================================== */
quint16 IpParser::checksum16(const quint8 *data, int len, quint32 sum)
{
    quint32 acc = sum;

    for (int i = 0; i + 1 < len; i += 2)
        acc += (quint32(data[i]) << 8) | quint32(data[i + 1]);

    if (len & 1)                                  // 长度为奇数时，最后补一个 0 字节
        acc += quint32(data[len - 1]) << 8;

    while (acc >> 16)                             // 进位回卷
        acc = (acc & 0xFFFF) + (acc >> 16);

    return quint16(~acc & 0xFFFF);
}

/* ==========================================================================
 * 服务类型解释：3 位优先级 + D/T/R 三个标志位
 * ========================================================================== */
QString IpParser::tosText(quint8 tos)
{
    if (tos == 0)
        return QStringLiteral("0x00 (默认，无特殊要求)");

    QStringList parts;
    const int precedence = (tos >> 5) & 0x07;
    if (precedence != 0)
        parts << QStringLiteral("优先级 %1").arg(precedence);
    if (tos & 0x10) parts << QStringLiteral("低延迟");
    if (tos & 0x08) parts << QStringLiteral("高吞吐");
    if (tos & 0x04) parts << QStringLiteral("高可靠");
    if (tos & 0x03) parts << QStringLiteral("保留位 %1").arg(tos & 0x03);

    return QStringLiteral("%1 (%2)").arg(hex2(tos), parts.join(QStringLiteral("，")));
}

/* ==========================================================================
 * 标志位解释
 * ========================================================================== */
QString IpParser::flagText(bool df, bool mf)
{
    QString meaning;
    if (df)
        meaning = QStringLiteral("不分片（数据报过大时丢弃并回 ICMP 差错）");
    else if (mf)
        meaning = QStringLiteral("还有后续分片（本包是一个分片）");
    else
        meaning = QStringLiteral("允许分片，且本包是完整数据报");

    return QStringLiteral("DF=%1  MF=%2  →  %3")
        .arg(df ? 1 : 0).arg(mf ? 1 : 0).arg(meaning);
}

/* ==========================================================================
 * ICMP 类型名（只列常见的几种，其余显示类型号）
 * ========================================================================== */
QString IpParser::icmpTypeText(quint8 type)
{
    switch (type) {
    case 0:  return QStringLiteral("Echo Reply 回显应答");
    case 3:  return QStringLiteral("Destination Unreachable 目的不可达");
    case 4:  return QStringLiteral("Source Quench 源点抑制");
    case 5:  return QStringLiteral("Redirect 重定向");
    case 8:  return QStringLiteral("Echo Request 回显请求");
    case 11: return QStringLiteral("Time Exceeded 超时");
    case 12: return QStringLiteral("Parameter Problem 参数问题");
    case 13: return QStringLiteral("Timestamp Request 时间戳请求");
    case 14: return QStringLiteral("Timestamp Reply 时间戳应答");
    default: return QStringLiteral("类型 %1").arg(int(type));
    }
}

/* ==========================================================================
 * 字段明细文本：界面下方详情面板的内容
 * ========================================================================== */
QString IpParser::describe(const PacketInfo &p)
{
    QString s;
    auto row = [&s](const QString &key, const QString &value) {
        s += padLabel(key, 14) + QStringLiteral(": ") + value + QLatin1Char('\n');
    };
    auto title = [&s](const QString &t) {
        s += QLatin1Char('\n') + t + QLatin1Char('\n');
        s += QString(24, QChar(0x2500)) + QLatin1Char('\n');   // ────────────
    };

    title(QStringLiteral("基本信息"));
    row(QStringLiteral("捕获序号"), QString::number(p.seq));
    row(QStringLiteral("捕获时间"),
        QDateTime::fromMSecsSinceEpoch(p.timeMs).toString(QStringLiteral("yyyy-MM-dd HH:mm:ss.zzz")));

    title(QStringLiteral("IP 首部"));
    row(QStringLiteral("版本号"), QStringLiteral("%1 (IPv4)").arg(int(p.version)));
    row(QStringLiteral("首部长度"),
        QStringLiteral("%1 字节（%2 × 4，含选项；无选项时为 20）")
            .arg(int(p.headerLen)).arg(int(p.headerLen / 4)));
    row(QStringLiteral("服务类型"), tosText(p.tos));
    row(QStringLiteral("总长度"),
        QStringLiteral("%1 字节（首部 %2 + 数据 %3）")
            .arg(p.totalLen).arg(int(p.headerLen)).arg(p.dataLen));
    row(QStringLiteral("标识"),
        QStringLiteral("%1（%2，同一数据报的各分片相同）").arg(hex4(p.ident)).arg(p.ident));
    row(QStringLiteral("标志"), flagText(p.flagDF, p.flagMF));
    row(QStringLiteral("片偏移"),
        QStringLiteral("%1（单位 8 字节，实际偏移 %2 字节）")
            .arg(p.fragOffset).arg(p.fragOffset * 8));
    row(QStringLiteral("生存时间"), QStringLiteral("%1（每经一台路由器减 1）").arg(int(p.ttl)));
    row(QStringLiteral("上层协议"), ipProtocolLabel(p.protocol));
    row(QStringLiteral("首部校验和"),
        hex4(p.headerChecksum) + QStringLiteral("  →  ")
            + (p.headerChecksumSkipped
                   ? QStringLiteral("未计算（本机发出的报文由网卡卸载校验和，字段为 0）")
                   : (p.headerChecksumOk ? QStringLiteral("校验正确")
                                         : QStringLiteral("校验失败（报文可能已损坏）"))));
    row(QStringLiteral("源 IP 地址"), p.srcIp);
    row(QStringLiteral("目的 IP 地址"), p.dstIp);

    title(QStringLiteral("数据部分"));
    row(QStringLiteral("数据长度"),
        QStringLiteral("%1 字节").arg(p.dataLen) + (p.truncated ? QStringLiteral("（实际抓到的字节少于该长度）") : QString()));

    if (p.hasPorts) {
        title(QStringLiteral("传输层端口"));
        row(QStringLiteral("源端口"), QString::number(p.srcPort));
        row(QStringLiteral("目的端口"), QString::number(p.dstPort));
    }

    if (p.hasIcmp) {
        title(QStringLiteral("ICMP 报文"));
        row(QStringLiteral("类型"), QStringLiteral("%1（%2）").arg(int(p.icmpType)).arg(icmpTypeText(p.icmpType)));
        row(QStringLiteral("代码"), QString::number(p.icmpCode));
        row(QStringLiteral("校验和"),
            hex4(p.icmpChecksum) + QStringLiteral("  →  ")
                + (p.icmpChecksumSkipped
                       ? QStringLiteral("未计算（本机发出，网卡卸载了校验和）")
                       : (p.icmpChecksumOk ? QStringLiteral("校验正确")
                                           : QStringLiteral("校验失败"))));
    }

    if (!p.head.isEmpty()) {
        title(QStringLiteral("首部十六进制（前 %1 字节）").arg(p.head.size()));
        s += hexDump(reinterpret_cast<const quint8 *>(p.head.constData()),
                     p.head.size(), p.head.size());
    }

    return s;
}

/* ==========================================================================
 * 十六进制转储：偏移 + 每行 16 字节，中间空一格方便数
 * ========================================================================== */
QString IpParser::hexDump(const quint8 *data, int len, int maxBytes)
{
    if (data == nullptr || len <= 0)
        return QStringLiteral("（无数据）\n");

    const int n = std::min(len, maxBytes);
    QString s;

    for (int i = 0; i < n; i += 16) {
        s += QString::asprintf("%04X  ", i);
        for (int j = 0; j < 16 && i + j < n; ++j) {
            if (j == 8)
                s += QLatin1Char(' ');              // 中间分组，读起来更省力
            s += QString::asprintf("%02X ", data[i + j]);
        }
        s += QLatin1Char('\n');
    }

    if (n < len)
        s += QStringLiteral("……（共 %1 字节，仅显示前 %2 字节）\n").arg(len).arg(n);

    return s;
}

/* ==========================================================================
 * 单行日志：任务书要求写入日志文件的 12 个字段全在内
 * ========================================================================== */
QString IpParser::toLogLine(const PacketInfo &p)
{
    QString line = QDateTime::fromMSecsSinceEpoch(p.timeMs)
                       .toString(QStringLiteral("yyyy-MM-dd HH:mm:ss.zzz"));
    line += QStringLiteral(" | #%1").arg(p.seq);
    line += QStringLiteral(" | 版本=%1").arg(int(p.version));
    line += QStringLiteral(" 首部长度=%1B").arg(int(p.headerLen));
    line += QStringLiteral(" 服务类型=%1").arg(hex2(p.tos));
    line += QStringLiteral(" 总长度=%1B").arg(p.totalLen);
    line += QStringLiteral(" 标识=%1").arg(hex4(p.ident));
    line += QStringLiteral(" 标志=%1").arg(ipFlagShort(p.flagDF, p.flagMF));
    line += QStringLiteral(" 片偏移=%1").arg(p.fragOffset);
    line += QStringLiteral(" TTL=%1").arg(int(p.ttl));
    line += QStringLiteral(" 协议=%1").arg(ipProtocolLabel(p.protocol));
    line += QStringLiteral(" 首部校验和=%1").arg(hex4(p.headerChecksum));
    line += QStringLiteral("(%1)").arg(p.headerChecksumSkipped ? QStringLiteral("未计算")
                                                              : (p.headerChecksumOk ? QStringLiteral("正确")
                                                                                   : QStringLiteral("错误")));
    line += QStringLiteral(" 源=%1 目的=%2").arg(p.srcIp, p.dstIp);
    line += QStringLiteral(" 数据长度=%1B").arg(p.dataLen);
    if (p.hasIcmp)
        line += QStringLiteral(" ICMP类型=%1 ICMP校验和=%2")
                    .arg(int(p.icmpType))
                    .arg(p.icmpChecksumSkipped ? QStringLiteral("未计算")
                                               : (p.icmpChecksumOk ? QStringLiteral("正确")
                                                                   : QStringLiteral("错误")));
    return line;
}
