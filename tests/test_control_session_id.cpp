// 回归测试：close / half-close 控制消息必须严格校验 sessionId，
// 不能用截断后的 double 误操作另一条会话。
#include <atomic>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstdio>
#include <functional>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

#define private public
#include "../src/server/session_manager.cpp"
#undef private

using namespace hwp;

static int g_failed = 0;
static int g_passed = 0;

#define CHECK(cond, name)                                                     \
  do {                                                                       \
    if (cond) {                                                              \
      g_passed++;                                                            \
    } else {                                                                 \
      g_failed++;                                                            \
      std::fprintf(stderr, "FAIL: %s (%s:%d)\n", name, __FILE__, __LINE__);  \
    }                                                                        \
  } while (0)

static JsonObject control(double id, const char* type) {
  JsonObject msg;
  JsonValue v;
  v.isString = true;
  v.str = type;
  msg["type"] = v;
  JsonValue n;
  n.isNumber = true;
  n.num = id;
  msg["sessionId"] = n;
  return msg;
}

int main() {
  ServerConfig cfg;
  {
    SessionManager mgr(nullptr, "127.0.0.1", cfg);
    // 一条正常的 sessionId=1 会话。
    auto session = std::make_shared<Session>(1u, "example.com", 443, kModeTcpOverWss);
    mgr.sessions_[1u] = session;

    // 小数 / 负数 / 超大 / inf / NaN 的 sessionId 都不得命中会话 1。
    const double bad[] = {1.5, 1.9, -1.0, 0.0, 4294967296.0,
                          std::numeric_limits<double>::infinity(),
                          std::numeric_limits<double>::quiet_NaN()};
    for (double n : bad) {
      // 每个畸形值独立验证：先复位会话 1，避免前一个值误删后影响后续断言
      session->uplinkClosed_.store(false);
      mgr.sessions_[1u] = session;
      mgr.handleHalfClose(control(n, "half-close"));
      CHECK(mgr.sessions_.count(1u) == 1, "half-close must ignore invalid sessionId");
      CHECK(!session->uplinkClosed_.load(), "half-close must not half-close session 1");
      mgr.handleClose(control(n, "close"));
      CHECK(mgr.sessions_.count(1u) == 1, "close must ignore invalid sessionId");
    }

    // 合法的 sessionId=1 仍然可以关闭。
    mgr.handleClose(control(1.0, "close"));
    CHECK(mgr.sessions_.empty(), "valid close removes session 1");
    mgr.stop();
  }

  std::fprintf(stdout, "passed=%d failed=%d\n", g_passed, g_failed);
  return g_failed == 0 ? 0 : 1;
}
