#include "session_manager.hpp"

#include <cmath>

#include <algorithm>
#include <cstring>
#include <set>

#include "../common/tcpsocket.hpp"
#include "../common/util.hpp"

namespace hwp {
namespace {

std::vector<DnsRecord> lookupAll(const std::string& host) {
  std::vector<DnsRecord> out;
  for (const auto& a : resolveAll(host)) out.push_back({a.address, a.family});
  return out;
}

/** 控制消息里的 sessionId 必须严格是 [kSessionIdMin, kSessionIdMax] 内的整数。
 *  JSON 数字按 double 解析：1.5 直接 static_cast 会截断成 1 而误操作别的会话，
 *  inf / NaN / 越界值转换成 uint32_t 更是未定义行为。 */
bool controlSessionId(const JsonObject& msg, uint32_t* out) {
  const auto it = msg.find("sessionId");
  if (it == msg.end() || !it->second.isNumber) return false;
  const double n = it->second.num;
  if (!std::isfinite(n) || std::floor(n) != n ||
      n < static_cast<double>(kSessionIdMin) ||
      n > static_cast<double>(kSessionIdMax)) {
    return false;
  }
  *out = static_cast<uint32_t>(n);
  return true;
}

}  // namespace

SessionManager::SessionManager(std::shared_ptr<WebSocket> ws, std::string clientIp,
                               const ServerConfig& cfg)
    : ws_(std::move(ws)), clientIp_(std::move(clientIp)), cfg_(cfg) {}

SessionManager::~SessionManager() { stop(); }

void SessionManager::start() {
  // 空闲巡检线程
  workers_.emplace_back([this] {
    while (!stopped_.load()) {
      std::unique_lock<std::mutex> lk(mutex_);
      cv_.wait_for(lk, std::chrono::seconds(5), [this] { return stopped_.load(); });
      if (stopped_.load()) break;
      lk.unlock();
      sweepIdle();
    }
  });
}

void SessionManager::stop() {
  if (stopped_.exchange(true)) return;
  cv_.notify_all();
  destroyAll("manager stopped");
  for (auto& t : workers_) {
    if (t.joinable()) t.join();
  }
  workers_.clear();
  {
    std::lock_guard<std::mutex> lk(mutex_);
    finishedWorkers_.clear();
  }
}

size_t SessionManager::sessionCount() {
  std::lock_guard<std::mutex> lk(mutex_);
  return sessions_.size();
}

void SessionManager::sendJson(const std::string& json) {
  if (ws_ && ws_->state() == WsState::Open) ws_->sendText(json);
}

void SessionManager::sendError(uint32_t sessionId, const std::string& message) {
  std::unordered_map<std::string, std::string> fields;
  if (sessionId != 0) fields["sessionId"] = std::to_string(sessionId);
  fields["message"] = message;
  // sessionId 需要是数字而非字符串：手工拼接
  std::string out = "{\"type\":\"error\",\"sessionId\":" + std::to_string(sessionId) +
                    ",\"message\":\"" + jsonEscape(message) + "\"}";
  sendJson(out);
}

void SessionManager::handleConnect(const JsonObject& msg) {
  // 校验统一放在协议层：明文 ws 与 TLS wss 两条 onText 路径都必须经过同一道关卡，
  // 不能依赖入口处（原先 if/else 两个分支都调用本函数，校验实际是死代码）。
  std::string reason;
  const auto spec = parseConnectSpec(msg, &reason);
  if (!spec) {
    // 即便其它字段非法，sessionId 有效时也要原样回带，否则客户端的
    // pending 会话匹配不上错误响应，调用方永远收不到回调。
    uint32_t rejectedId = 0;
    controlSessionId(msg, &rejectedId);
    sendError(rejectedId, reason.empty() ? "invalid connect message" : reason);
    return;
  }
  const uint32_t sessionId = spec->sessionId;
  const std::string host = spec->host;
  const uint16_t port = spec->port;
  const std::string mode = spec->mode;
  if (mode != kModeTcpOverWss) {
    sendError(sessionId, "unsupported mode: " + mode);
    return;
  }

  if (closed_.load()) return;

  {
    std::lock_guard<std::mutex> lk(mutex_);
    if (sessions_.count(sessionId)) {
      sendError(sessionId, "duplicate sessionId");
      return;
    }
    if (static_cast<int>(sessions_.size()) >= cfg_.maxSessionsPerConnection) {
      sendError(sessionId, "per-connection session limit reached");
      return;
    }
  }

  auto session = std::make_shared<Session>(sessionId, host, port, mode);
  {
    std::lock_guard<std::mutex> lk(mutex_);
    sessions_[sessionId] = session;
  }

  // SSRF 校验（与 Node 版一致：校验解析后的全部 IP）
  const GuardResult guard = guardTarget(host, lookupAll);
  if (closed_.load()) {
    std::lock_guard<std::mutex> lk(mutex_);
    sessions_.erase(sessionId);
    return;
  }
  if (!guard.ok) {
    sendError(sessionId, guard.reason);
    std::lock_guard<std::mutex> lk(mutex_);
    sessions_.erase(sessionId);
    return;
  }

  // 关键：连接使用「校验通过的 IP」，避免 DNS rebinding / TOCTOU
  std::string connectHost = guard.addresses.empty() ? host : guard.addresses[0];
  if (cfg_.connectOverride) connectHost = cfg_.connectOverride(connectHost, host);

  auto sock = TcpSocket::connectTo(connectHost, port, cfg_.connectTimeoutMs);
  if (!sock) {
    sendError(sessionId, "target socket error: connect failed");
    closeSession(session, "connect failed", false);
    return;
  }
  sock->setNoDelay(true);
  session->socket_ = sock;
  session->lastActiveMs_ = nowMs();

  {
    std::lock_guard<std::mutex> lk(mutex_);
    if (closed_.load() || !sessions_.count(sessionId)) {
      session->socket_.reset();
      return;
    }
  }

  sendJson("{\"type\":\"connected\",\"sessionId\":" + std::to_string(sessionId) + "}");

  // 目标 → WSS 读线程
  std::thread t([this, session] { targetReadLoop(session); });
  {
    std::lock_guard<std::mutex> lk(mutex_);
    workers_.push_back(std::move(t));
    if (workers_.size() > 64) reapWorkersLocked();
  }
}

void SessionManager::targetReadLoop(std::shared_ptr<Session> session) {
  Bytes buf(64 * 1024);
  while (!stopped_.load()) {
    if (!session->socket_) break;
    const ssize_t n = session->socket_->readSome(buf.data(), buf.size(), 500);
    if (n == 0) {
      closeSession(session, "target closed", true);
      break;
    }
    if (n < 0) {
      // 超时 / 错误：检查空闲
      const int64_t idleFor = nowMs() - session->lastActiveMs_;
      if (idleFor > cfg_.idleTimeoutMs) {
        closeSession(session, "target idle timeout", true);
        break;
      }
      continue;
    }
    session->lastActiveMs_ = nowMs();
    // 下行背压
    while (!stopped_.load() && ws_ && ws_->state() == WsState::Open) {
      // 简化实现：WebSocket 写为阻塞写，缓冲即发；背压通过小分片自然形成
      break;
    }
    Bytes frame = encodeDataFrame(session->id_, buf.data(), static_cast<size_t>(n));
    if (!ws_ || ws_->state() != WsState::Open) {
      closeSession(session, "wss closed", false);
      break;
    }
    if (!ws_->sendBinary(frame.data(), frame.size())) {
      closeSession(session, "wss send failed", false);
      break;
    }
  }
  // 读线程退出时登记自身 id，reapWorkersLocked 才能在别的线程里 join 它。
  // 此前 finishedWorkers_ 从未被写入，workers_ 里已结束的 thread 句柄永不回收。
  std::lock_guard<std::mutex> lk(mutex_);
  finishedWorkers_.insert(std::this_thread::get_id());
}

void SessionManager::handleData(const uint8_t* data, size_t len) {
  if (closed_.load()) return;
  const auto frame = decodeDataFrame(data, len);
  if (!frame) return;
  std::shared_ptr<Session> session;
  {
    std::lock_guard<std::mutex> lk(mutex_);
    const auto it = sessions_.find(frame->sessionId);
    if (it == sessions_.end()) return;
    session = it->second;
  }
  if (!session->socket_ || session->uplinkClosed_.load()) return;
  session->lastActiveMs_ = nowMs();
  if (!session->socket_->writeAll(frame->payload, frame->len)) {
    closeSession(session, "target write failed", true);
  }
}

void SessionManager::handleHalfClose(const JsonObject& msg) {
  if (closed_.load()) return;
  uint32_t sessionId = 0;
  if (!controlSessionId(msg, &sessionId)) return;
  std::shared_ptr<Session> session;
  {
    std::lock_guard<std::mutex> lk(mutex_);
    const auto it = sessions_.find(sessionId);
    if (it == sessions_.end()) return;
    session = it->second;
  }
  session->uplinkClosed_.store(true);
  session->lastActiveMs_ = nowMs();
  if (session->socket_) session->socket_->shutdownWrite();
}

void SessionManager::handleClose(const JsonObject& msg) {
  uint32_t sessionId = 0;
  if (!controlSessionId(msg, &sessionId)) return;
  std::shared_ptr<Session> session;
  {
    std::lock_guard<std::mutex> lk(mutex_);
    const auto it = sessions_.find(sessionId);
    if (it == sessions_.end()) return;
    session = it->second;
  }
  closeSession(session, "client closed", false);
}

void SessionManager::sweepIdle() {
  std::vector<std::shared_ptr<Session>> idle;
  const int64_t now = nowMs();
  {
    std::lock_guard<std::mutex> lk(mutex_);
    for (auto& kv : sessions_) {
      if (now - kv.second->lastActiveMs_ > cfg_.idleTimeoutMs) idle.push_back(kv.second);
    }
  }
  for (auto& s : idle) closeSession(s, "idle timeout", true);
}

void SessionManager::closeSession(std::shared_ptr<Session> session, const std::string& reason,
                                  bool notifyClient) {
  if (!session) return;
  bool removed = false;
  {
    std::lock_guard<std::mutex> lk(mutex_);
    const auto it = sessions_.find(session->id_);
    if (it != sessions_.end()) {
      sessions_.erase(it);
      removed = true;
    }
  }
  if (!removed && reason != "manager stopped") return;
  if (session->socket_) {
    session->socket_->close();
    session->socket_.reset();
  }
  if (notifyClient) {
    sendJson("{\"type\":\"close\",\"sessionId\":" + std::to_string(session->id_) +
             ",\"reason\":\"" + jsonEscape(reason) + "\"}");
  }
}

void SessionManager::reapWorkersLocked() {
  std::vector<std::thread> keep;
  keep.reserve(workers_.size());
  for (auto& t : workers_) {
    const std::thread::id id = t.get_id();
    if (finishedWorkers_.count(id)) {
      if (t.joinable()) t.join();
      finishedWorkers_.erase(id);
    } else {
      keep.push_back(std::move(t));
    }
  }
  workers_ = std::move(keep);
}

void SessionManager::reapWorkers(bool) {
  std::lock_guard<std::mutex> lk(mutex_);
  reapWorkersLocked();
}

void SessionManager::destroyAll(const std::string& reason) {
  closed_.store(true);
  std::vector<std::shared_ptr<Session>> all;
  {
    std::lock_guard<std::mutex> lk(mutex_);
    for (auto& kv : sessions_) all.push_back(kv.second);
    sessions_.clear();
  }
  for (auto& s : all) {
    if (s->socket_) {
      s->socket_->close();
      s->socket_.reset();
    }
    sendJson("{\"type\":\"close\",\"sessionId\":" + std::to_string(s->id_) +
             ",\"reason\":\"" + jsonEscape(reason) + "\"}");
  }
  // 读线程会因 socket 关闭而自然退出
  std::vector<std::thread> pending;
  {
    std::lock_guard<std::mutex> lk(mutex_);
    pending.swap(workers_);
  }
  for (auto& t : pending) {
    if (t.joinable() && t.get_id() != std::this_thread::get_id()) t.join();
  }
}

}  // namespace hwp
