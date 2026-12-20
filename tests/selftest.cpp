// 单元自测：帧协议 / SSRF 规则 / WebSocket 握手 / SHA1 / Base64
#include <cassert>
#include <cstdio>
#include <stdexcept>
#include <string>
#include <thread>
#include <chrono>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <netinet/in.h>
#include <sys/socket.h>
#endif

#include "../src/client/local_proxy.hpp"
#include "../src/client/tunnel.hpp"
#include "../src/common/base64.hpp"
#include "../src/common/protocol.hpp"
#include "../src/common/sha1.hpp"
#include "../src/common/ssrf.hpp"
#include "../src/common/util.hpp"
#include "../src/common/websocket.hpp"

using namespace hwp;

static int g_failed = 0;
static int g_passed = 0;

#define CHECK(cond, name)                                                      \
  do {                                                                         \
    if (cond) {                                                                \
      g_passed++;                                                              \
    } else {                                                                   \
      g_failed++;                                                              \
      std::fprintf(stderr, "FAIL: %s (%s:%d)\n", std::string(name).c_str(),    \
                   __FILE__, __LINE__);                                        \
    }                                                                          \
  } while (0)

static void testProtocol() {
  const Bytes payload = {'h', 'i'};
  const Bytes frame = encodeDataFrame(0x12345678u, payload);
  CHECK(frame.size() == 6, "frame size");
  CHECK(frame[0] == 0x12 && frame[1] == 0x34 && frame[2] == 0x56 && frame[3] == 0x78,
        "frame big-endian sessionId");
  const auto d = decodeDataFrame(frame.data(), frame.size());
  CHECK(d.has_value(), "decode ok");
  CHECK(d->sessionId == 0x12345678u, "decoded sessionId");
  CHECK(d->len == 2 && d->payload[0] == 'h', "decoded payload");
  CHECK(!decodeDataFrame(frame.data(), 3).has_value(), "short frame rejected");
  CHECK(!decodeDataFrame(nullptr, 0).has_value(), "null frame rejected");

  const auto msg = parseControlMessage(
      R"({"type":"connect","sessionId":305419896,"host":"example.com","port":443,"mode":"tcp-over-wss"})");
  CHECK(msg.has_value(), "parse connect");
  CHECK(msg->at("type").str == "connect", "type field");
  CHECK(msg->at("sessionId").num == 305419896, "sessionId number");
  CHECK(msg->at("host").str == "example.com", "host string");
  CHECK(msg->at("port").num == 443, "port number");
  CHECK(!parseControlMessage("not json").has_value(), "invalid json rejected");
  CHECK(!parseControlMessage(R"({"foo":1})").has_value(), "missing type rejected");
  CHECK(!parseControlMessage(R"({"sessionId":1})").has_value(), "missing type (num only) rejected");

  // 未知字段 / 嵌套对象也要能解析
  const auto msg2 = parseControlMessage(
      R"({"type":"close","sessionId":7,"reason":"target closed","extra":{"a":[1,2]}})");
  CHECK(msg2.has_value(), "parse close with nested field");
  CHECK(msg2->at("reason").str == "target closed", "reason field");

  CHECK(isValidSessionId(1) && isValidSessionId(0xffffffffu), "valid sessionIds");
  CHECK(isValidPort(1) && isValidPort(65535) && !isValidPort(0), "port validation");

  const std::string cm = controlMessage("close", {{"sessionId", "5"}});
  CHECK(cm.find("\"type\":\"close\"") != std::string::npos, "controlMessage type");
  CHECK(cm.find("\"sessionId\":\"5\"") != std::string::npos, "controlMessage field");
}

static void testSsrf() {
  const char* blocked[] = {
      "0.0.0.0", "0.1.2.3", "10.0.0.5", "100.64.0.1", "127.0.0.1", "169.254.169.254",
      "172.16.0.1", "172.31.255.255", "192.168.1.1", "224.0.0.1", "240.0.0.1", "255.255.255.255",
      "::", "::1", "64:ff9b::1", "2002::1", "fc00::1", "fd00::1", "fe80::1", "::ffff:127.0.0.1",
      "::ffff:10.0.0.1",
  };
  for (const char* ip : blocked) {
    const auto r = isBlockedIp(ip);
    CHECK(r.blocked, std::string("blocked: ") + ip);
  }
  const char* allowed[] = {"8.8.8.8", "1.1.1.1", "172.15.0.1", "172.32.0.1", "100.63.0.1",
                           "100.128.0.1", "11.0.0.1", "2001:4860:4860::8888", "2606:4700::1",
                           "::ffff:8.8.8.8"};
  for (const char* ip : allowed) {
    const auto r = isBlockedIp(ip);
    CHECK(!r.blocked, std::string("allowed: ") + ip);
  }

  CHECK(isIpLiteral("1.2.3.4") == 4, "ipv4 literal");
  CHECK(isIpLiteral("::1") == 6, "ipv6 literal");
  CHECK(isIpLiteral("example.com") == 0, "not a literal");

  // guardTarget：字面私有 IP 直接拒绝
  auto g1 = guardTarget("10.0.0.5", nullptr);
  CHECK(!g1.ok && g1.reason.find("blocked range 10.0.0.0/8") != std::string::npos,
        "guard rejects private literal");
  // 字面公网 IP 放行
  auto g2 = guardTarget("8.8.8.8", nullptr);
  CHECK(g2.ok && g2.addresses.size() == 1, "guard allows public literal");
  // 域名解析到私有地址 → 拒绝
  auto g3 = guardTarget("evil.example", [](const std::string&) {
    return std::vector<DnsRecord>{{"192.168.1.1", 4}};
  });
  CHECK(!g3.ok && g3.reason.find("resolves to blocked range") != std::string::npos,
        "guard rejects domain resolving to private");
  // 域名解析全部公网 → 放行
  auto g4 = guardTarget("good.example", [](const std::string&) {
    return std::vector<DnsRecord>{{"1.1.1.1", 4}, {"2606:4700::1", 6}};
  });
  CHECK(g4.ok && g4.addresses.size() == 2, "guard allows public domain");
  // 解析失败 → 拒绝
  auto g5 = guardTarget("bad.example", [](const std::string&) -> std::vector<DnsRecord> {
    throw std::runtime_error("ENOTFOUND");
  });
  CHECK(!g5.ok && g5.reason.find("DNS resolve failed") != std::string::npos,
        "guard handles dns failure");
  // 空 host
  CHECK(!guardTarget("", nullptr).ok, "guard rejects empty host");
}

static void testHashAndBase64() {
  uint8_t digest[20];
  Sha1::hash("abc", digest);
  const std::string hex = [] (const uint8_t* d) {
    char buf[41];
    for (int i = 0; i < 20; i++) std::snprintf(buf + i * 2, 3, "%02x", d[i]);
    return std::string(buf, 40);
  }(digest);
  CHECK(hex == "a9993e364706816aba3e25717850c26c9cd0d89d", "sha1(abc)");

  // RFC 6455 示例：Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==
  CHECK(WebSocket::acceptKey("dGhlIHNhbXBsZSBub25jZQ==") == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=",
        "websocket accept key (RFC6455 sample)");

  CHECK(base64Encode("f") == "Zg==", "base64 f");
  CHECK(base64Encode("fo") == "Zm8=", "base64 fo");
  CHECK(base64Encode("foo") == "Zm9v", "base64 foo");
  CHECK(base64Encode("foob") == "Zm9vYg==", "base64 foob");
  CHECK(base64Encode("fooba") == "Zm9vYmE=", "base64 fooba");
  CHECK(base64Encode("foobar") == "Zm9vYmFy", "base64 foobar");
  std::vector<uint8_t> dec;
  CHECK(base64Decode("Zm9vYmFy", dec) && std::string(dec.begin(), dec.end()) == "foobar",
        "base64 decode");
}

// ------------------------------------------------------------------
// 审查回归：connect 消息严格校验 / 端口字符串 / ws(s) URL 默认端口
// ------------------------------------------------------------------
static std::optional<ConnectSpec> specFrom(const std::string& text, std::string* reason = nullptr) {
  const auto msg = parseControlMessage(text);
  if (!msg) return std::nullopt;
  return parseConnectSpec(*msg, reason);
}

static void testConnectSpec() {
  const std::string ok =
      R"({"type":"connect","sessionId":305419896,"host":"example.com","port":443,"mode":"tcp-over-wss"})";
  std::string reason;
  const auto s = specFrom(ok, &reason);
  CHECK(s.has_value(), "valid connect spec");
  if (s) {
    CHECK(s->sessionId == 305419896u, "connect spec sessionId");
    CHECK(s->host == "example.com", "connect spec host");
    CHECK(s->port == 443, "connect spec port");
    CHECK(s->mode == kModeTcpOverWss, "connect spec mode");
  }
  CHECK(reason.empty(), "valid connect reason empty");

  const auto noMode = specFrom(R"({"type":"connect","sessionId":1,"host":"h","port":80})");
  CHECK(noMode.has_value() && noMode->mode == kModeTcpOverWss, "default mode");

  // port 越界/非整数/非法值：原先 static_cast<uint16_t> 会把 70000 截断成 4464
  const char* badPorts[] = {
      R"({"type":"connect","sessionId":1,"host":"h","port":70000})",
      R"({"type":"connect","sessionId":1,"host":"h","port":0})",
      R"({"type":"connect","sessionId":1,"host":"h","port":-1})",
      R"({"type":"connect","sessionId":1,"host":"h","port":443.5})",
      R"({"type":"connect","sessionId":1,"host":"h","port":1e309})",
      R"({"type":"connect","sessionId":1,"host":"h","port":"443"})",
      R"({"type":"connect","sessionId":1,"host":"h"})",
  };
  for (const char* raw : badPorts) {
    CHECK(!specFrom(raw).has_value(), std::string("reject bad port: ") + raw);
  }
  const char* badIds[] = {
      R"({"type":"connect","sessionId":0,"host":"h","port":443})",
      R"({"type":"connect","sessionId":4294967296,"host":"h","port":443})",
      R"({"type":"connect","sessionId":1.5,"host":"h","port":443})",
      R"({"type":"connect","sessionId":-1,"host":"h","port":443})",
      R"({"type":"connect","sessionId":"1","host":"h","port":443})",
      R"({"type":"connect","host":"h","port":443})",
  };
  for (const char* raw : badIds) {
    CHECK(!specFrom(raw).has_value(), std::string("reject bad sessionId: ") + raw);
  }
  CHECK(!specFrom(R"({"type":"connect","sessionId":1,"host":"","port":443})").has_value(),
        "reject empty host");
  CHECK(!specFrom(R"({"type":"connect","sessionId":1,"host":"h","port":443,"mode":""})").has_value(),
        "reject empty mode");
  CHECK(!specFrom(R"({"type":"connect","sessionId":1,"host":"h","port":443,"mode":7})").has_value(),
        "reject non-string mode");
  CHECK(!specFrom("not json").has_value(), "reject non-json");
  CHECK(!specFrom(R"({"type":"close","sessionId":1,"host":"h","port":443})").has_value(),
        "reject non-connect type");

  std::string why;
  CHECK(!specFrom(R"({"type":"connect","sessionId":1,"host":"h","port":70000})", &why).has_value(),
        "bad port rejected with reason");
  CHECK(why.find("port") != std::string::npos, "reason mentions port");
}

static void testPortParsing() {
  uint16_t port = 0;
  CHECK(parsePortString("80", port) && port == 80, "parsePortString 80");
  CHECK(parsePortString("65535", port) && port == 65535, "parsePortString 65535");
  CHECK(parsePortString("1", port) && port == 1, "parsePortString 1");
  const char* bad[] = {"", "0", "65536", "70000", "-1", "80abc", "abc", "999999999999", " 80", "8 0"};
  for (const char* raw : bad) {
    CHECK(!parsePortString(raw, port), std::string("parsePortString rejects: ") + raw);
  }

  std::string host;
  CHECK(parseHostHeader("example.com", 80, host, port) && host == "example.com" && port == 80,
        "parseHostHeader default port");
  CHECK(parseHostHeader("example.com:443", 80, host, port) && port == 443,
        "parseHostHeader explicit port");
  CHECK(!parseHostHeader("example.com:70000", 80, host, port), "parseHostHeader rejects 70000");
  CHECK(!parseHostHeader("example.com:0", 80, host, port), "parseHostHeader rejects 0");
  CHECK(parseHostHeader("[::1]:443", 80, host, port) && host == "::1" && port == 443,
        "parseHostHeader ipv6");
  CHECK(!parseHostHeader("[::1]:70000", 80, host, port), "parseHostHeader ipv6 rejects 70000");
  CHECK(parseHostHeader("[::1]", 443, host, port) && port == 443,
        "parseHostHeader ipv6 default");

  CHECK(parseAbsoluteTarget("http://example.com:8080/path", host, port) && port == 8080,
        "parseAbsoluteTarget http");
  CHECK(parseAbsoluteTarget("https://example.com/x", host, port) && port == 443,
        "parseAbsoluteTarget https");
  CHECK(!parseAbsoluteTarget("http://example.com:70000/x", host, port),
        "parseAbsoluteTarget rejects 70000");
  CHECK(!parseAbsoluteTarget("/relative", host, port), "parseAbsoluteTarget rejects relative");

  // 前导零合法：不能只因为字符串长度 > 5 就拒绝
  CHECK(parsePortString("00000080", port) && port == 80, "parsePortString leading zeroes");
  CHECK(parsePortString("0000065535", port) && port == 65535,
        "parsePortString long leading zeroes");
  CHECK(!parsePortString("0000065536", port), "parsePortString leading zeroes out of range");
  // 非 IPv6 authority 的冒号必须当作显式端口分隔符
  CHECK(!parseHostHeader("example.com:", 80, host, port), "parseHostHeader rejects empty port");
  CHECK(!parseHostHeader("example.com:http", 80, host, port),
        "parseHostHeader rejects non-digit port");
  CHECK(!parseHostHeader("example.com:443:80", 80, host, port),
        "parseHostHeader rejects multiple colons");
  ParsedUrl u;
  CHECK(parseWsUrl("ws://example.com:00000080/", u) && u.port == 80,
        "parseWsUrl leading-zero port");
}

static void testWsUrl() {
  ParsedUrl u;
  CHECK(parseWsUrl("wss://example.com/", u) && u.tls && u.port == 443 && u.host == "example.com",
        "wss default port 443");
  CHECK(parseWsUrl("https://example.com/", u) && u.tls && u.port == 443, "https default port 443");
  CHECK(parseWsUrl("example.com/", u) && u.tls && u.port == 443, "no-scheme default port 443");
  CHECK(parseWsUrl("ws://example.com/", u) && !u.tls && u.port == 80, "ws default port 80");
  CHECK(parseWsUrl("http://example.com/", u) && !u.tls && u.port == 80, "http default port 80");
  CHECK(u.hostHeader == "example.com:80", "hostHeader uses parsed port");
  CHECK(parseWsUrl("ws://example.com:18446/", u) && u.port == 18446, "ws explicit port");
  CHECK(parseWsUrl("wss://example.com:8443/foo", u) && u.port == 8443 && u.path == "/foo",
        "wss explicit port and path");
  CHECK(!parseWsUrl("ws://example.com:70000/", u), "ws rejects port 70000");
  CHECK(!parseWsUrl("wss://example.com:70000/", u), "wss rejects port 70000");
  CHECK(!parseWsUrl("ws://example.com:0/", u), "ws rejects port 0");
  CHECK(!parseWsUrl("ws:///", u), "ws rejects empty host");
}

/** readUntil 找到分隔符后不能丢弃同一批读到的后续字节（如 POST 请求体）。 */
static void testReadUntilPreservesTail() {
  std::string err;
  auto listener = TcpSocket::listenOn("127.0.0.1", 0, &err);
  CHECK(listener != nullptr, "loopback listener created");
  if (!listener) return;

  sockaddr_storage ss{};
  socklen_t slen = sizeof(ss);
  if (::getsockname(listener->fd(), reinterpret_cast<sockaddr*>(&ss), &slen) != 0) return;
  uint16_t port = 0;
  if (ss.ss_family == AF_INET) {
    port = ntohs(reinterpret_cast<sockaddr_in*>(&ss)->sin_port);
  } else if (ss.ss_family == AF_INET6) {
    port = ntohs(reinterpret_cast<sockaddr_in6*>(&ss)->sin6_port);
  }
  CHECK(port != 0, "ephemeral port resolved");
  if (!port) return;

  auto client = TcpSocket::connectTo("127.0.0.1", port, 2000);
  auto server = listener->acceptConn(2000);
  CHECK(client != nullptr && server != nullptr, "loopback connection established");
  if (!client || !server) return;

  const std::string head = "POST /upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: 11\r\n\r\n";
  const std::string body = "hello world";
  const std::string wire = head + body;
  CHECK(client->writeAll(reinterpret_cast<const uint8_t*>(wire.data()), wire.size()),
        "write header and body in one send");
  // 让同一个 TCP 段里的全部字节都到达接收缓冲，消除分片带来的偶发性
  std::this_thread::sleep_for(std::chrono::milliseconds(20));

  std::string got;
  CHECK(server->readUntil("\r\n\r\n", got, 64 * 1024, 2000), "readUntil finds delimiter");
  CHECK(got == head, "readUntil returns exactly up to the delimiter");

  uint8_t buf[64];
  const ssize_t n = server->readSome(buf, sizeof(buf), 2000);
  CHECK(n == static_cast<ssize_t>(body.size()) &&
            std::string(reinterpret_cast<char*>(buf), n > 0 ? static_cast<size_t>(n) : 0) == body,
        "readUntil must not swallow bytes after the delimiter");
}

int main() {
  testProtocol();
  testSsrf();
  testHashAndBase64();
  testConnectSpec();
  testPortParsing();
  testWsUrl();
  testReadUntilPreservesTail();
  std::printf("passed=%d failed=%d\n", g_passed, g_failed);
  return g_failed == 0 ? 0 : 1;
}
