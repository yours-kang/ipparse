#ifndef IPPARSER_H
#define IPPARSER_H

#include "ippacket.h"

/* ==========================================================================
 * IP 报文解析器
 *
 * 这是一个纯粹的"计算模块"：不碰界面、不碰套接字，输入一段字节、输出一个
 * PacketInfo，因此可以脱离抓包单独做单元自检（见 main.cpp 的 --selftest）。
 * ========================================================================== */
class IpParser
{
public:
    /* 解析一个 IP 包
     *   data / size ：原始字节，从 IP 首部的第一个字节开始
     *   timeMs      ：捕获时刻（epoch 毫秒）
     *   seq         ：捕获序号
     *   out         ：解析结果
     *   error       ：失败原因，可为 nullptr
     * 返回 true 表示解析成功；false 表示报文畸形（长度不足、版本不对、
     * 首部长度非法等），此时 out 内容不可用。
     */
    static bool parse(const quint8 *data, int size, qint64 timeMs, quint64 seq,
                      PacketInfo &out, QString *error = nullptr);

    /* 16 位反码求和校验和（RFC 1071）。
     * 定义：把数据按 16 位一组累加，进位上翻，最后取反。
     * 用法特点：对"包含校验和字段在内的整段数据"计算，结果应为 0 才算正确。
     * sum 参数用于累加上一次的中间结果（ICMP 需要伪首部时可复用）。
     */
    static quint16 checksum16(const quint8 *data, int len, quint32 sum = 0);

    /* 生成字段明细文本，供界面下方"字段详解"面板显示 */
    static QString describe(const PacketInfo &info);

    /* 十六进制转储 */
    static QString hexDump(const quint8 *data, int len, int maxBytes = 64);

    /* 生成单行日志文本 */
    static QString toLogLine(const PacketInfo &info);

    /* 服务类型的可读解释 */
    static QString tosText(quint8 tos);

    /* 标志位 + 片偏移的可读解释 */
    static QString flagText(bool df, bool mf);

    /* ICMP 类型号的名称 */
    static QString icmpTypeText(quint8 type);
};

#endif // IPPARSER_H
