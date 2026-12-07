#ifndef IPPACKET_H
#define IPPACKET_H

#include <QtGlobal>
#include <QString>
#include <QByteArray>
#include <QMetaType>

/* ==========================================================================
 * IP 数据包相关的数据定义
 * 参考：RFC 791（IP 协议）、RFC 792（ICMP 协议）、
 *       谢希仁《计算机网络》第 8 版 4.2 节（IP 数据报的格式）
 * ========================================================================== */

/* --------------------------------------------------------------------------
 * IP 首部 20 字节的"定长部分"。
 *
 * 有两个地方需要注意：
 * 1. 报文里所有多字节字段都按大端（网络字节序）存放。本结构只是把报文
 *    原样搬进内存，所以 totalLen / ident 等字段取出来以后必须做字节序
 *    转换（qFromBigEndian），不能直接当数值用。
 * 2. 首部还可能带 0~40 字节的选项字段，长度由 verIhl 的低 4 位给出，
 *    所以结构本身只能描述这 20 字节，选项部分要用偏移量另行处理。
 * -------------------------------------------------------------------------- */
#pragma pack(push, 1)
struct IpHeaderRaw
{
    quint8  verIhl;      // 高 4 位：版本号（IPv4 为 4）  低 4 位：首部长度（单位 4 字节）
    quint8  tos;         // 服务类型 TOS / 区分服务 DS
    quint16 totalLen;    // 总长度：首部 + 数据，单位字节，最长为 65535
    quint16 ident;       // 标识：同一个数据报的各分片此字段相同，用于重组
    quint16 flagsFrag;   // 高 3 位：标志（保留位 / DF 不分片 / MF 还有分片）
                         // 低 13 位：片偏移，单位 8 字节
    quint8  ttl;         // 生存时间 TTL：每经过一台路由器减 1，减到 0 即丢弃
    quint8  protocol;    // 上层协议号：1=ICMP 2=IGMP 6=TCP 17=UDP 等
    quint16 checksum;    // 首部校验和：只校验首部的 20~60 字节，不含数据
    quint32 srcIp;       // 源 IP 地址
    quint32 dstIp;       // 目的 IP 地址
};
#pragma pack(pop)

static_assert(sizeof(IpHeaderRaw) == 20, "IP 首部定长部分必须是 20 字节");

/* --------------------------------------------------------------------------
 * 一个解析完成的 IP 包。
 * 所有字段都已换算成本机语义（字节、十进制、点分十进制），可直接送界面显示。
 * -------------------------------------------------------------------------- */
struct PacketInfo
{
    quint64 seq    = 0;      // 捕获序号，从 1 开始
    qint64  timeMs = 0;      // 捕获时刻（epoch 毫秒）

    // ---- IP 首部的 12 个字段 ----
    quint8  version       = 0;      // 版本号
    quint8  headerLen     = 0;      // 首部长度，字节（20 ~ 60）
    quint8  tos           = 0;      // 服务类型
    quint16 totalLen      = 0;      // 总长度
    quint16 ident         = 0;      // 标识
    bool    flagDF        = false;  // 不分片标志 DF
    bool    flagMF        = false;  // 还有分片标志 MF
    quint16 fragOffset    = 0;      // 片偏移，单位 8 字节
    quint8  ttl           = 0;      // 生存时间
    quint8  protocol      = 0;      // 上层协议号
    quint16 headerChecksum = 0;     // 首部校验和原值
    bool    headerChecksumOk = false; // 首部校验和验证结果
    bool    headerChecksumSkipped = false; // 校验和字段为 0x0000，未参与验证（见下）
    QString srcIp;                  // 源地址，点分十进制
    QString dstIp;                  // 目的地址，点分十进制

    // ---- 数据部分 ----
    quint16 dataLen   = 0;      // 数据长度 = 总长度 - 首部长度
    bool    truncated = false;  // 实际抓到的字节少于报文声明长度（截断）

    // ---- ICMP 附加信息（仅协议号 1 时有意义）----
    bool    hasIcmp        = false;
    quint8  icmpType       = 0;
    quint8  icmpCode       = 0;
    quint16 icmpChecksum   = 0;
    bool    icmpChecksumOk = false;
    bool    icmpChecksumSkipped = false;

    // ---- 传输层端口（仅 TCP/UDP 时有意义，供详情面板显示）----
    bool    hasPorts = false;
    quint16 srcPort  = 0;
    quint16 dstPort  = 0;

    // ---- 报文前 64 字节副本，供详情面板做十六进制转储 ----
    QByteArray head;
};

Q_DECLARE_METATYPE(PacketInfo)

/* --------------------------------------------------------------------------
 * 协议号 → 名称，取自任务书表格
 * -------------------------------------------------------------------------- */
inline QString ipProtocolName(quint8 protocol)
{
    switch (protocol) {
    case 1:  return QStringLiteral("ICMP");
    case 2:  return QStringLiteral("IGMP");
    case 4:  return QStringLiteral("IP");
    case 6:  return QStringLiteral("TCP");
    case 8:  return QStringLiteral("EGP");
    case 9:  return QStringLiteral("IGP");
    case 17: return QStringLiteral("UDP");
    case 41: return QStringLiteral("IPv6");
    case 47: return QStringLiteral("GRE");
    case 50: return QStringLiteral("ESP");
    case 51: return QStringLiteral("AH");
    case 58: return QStringLiteral("ICMPv6");
    case 89: return QStringLiteral("OSPF");
    default: return QString::number(protocol);   // 未知协议直接显示协议号
    }
}

/* 协议号 → "名称(号)"，表格与日志统一用这种写法 */
inline QString ipProtocolLabel(quint8 protocol)
{
    return QStringLiteral("%1(%2)").arg(ipProtocolName(protocol)).arg(int(protocol));
}

/* 两个标志位 → 简短文字，表格里用 */
inline QString ipFlagShort(bool df, bool mf)
{
    if (df && mf) return QStringLiteral("DF+MF");
    if (df)       return QStringLiteral("DF");
    if (mf)       return QStringLiteral("MF");
    return QStringLiteral("—");
}

/* 服务类型的简短写法，表格列宽有限，详细解释放在“字段详解”面板 */
inline QString ipTosShort(quint8 tos)
{
    if (tos == 0)
        return QStringLiteral("0x00 默认");
    return QString::asprintf("0x%02X 有要求", unsigned(tos));
}

#endif // IPPACKET_H
