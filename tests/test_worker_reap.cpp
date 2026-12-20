// 回归测试：目标读线程退出后，workers_ 里的 std::thread 句柄应能被回收。
//
// 直接包含实现文件是为了检查 SessionManager 的私有回收状态，避免为测试
// 单独导出可观测性接口。这是本翻译单元专用的侵入式检查。
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

// 先让标准库头完成包含，再做测试专用的访问控制调整。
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

int main() {
  ServerConfig cfg;
  {
    SessionManager mgr(nullptr, "127.0.0.1", cfg);

    // 模拟 3 条已结束的读线程：线程退出后登记自己的 id。
    for (int i = 0; i < 3; i++) {
      std::thread t([] {});
      const std::thread::id id = t.get_id();
      mgr.workers_.push_back(std::move(t));
      mgr.finishedWorkers_.insert(id);
    }
    // 一条仍在运行的线程不能被误回收。
    std::mutex m;
    std::condition_variable cv;
    bool release = false;
    std::thread live([&] {
      std::unique_lock<std::mutex> lk(m);
      cv.wait(lk, [&] { return release; });
    });
    mgr.workers_.push_back(std::move(live));

    CHECK(mgr.workers_.size() == 4, "4 worker handles before reap");
    mgr.reapWorkers();
    CHECK(mgr.workers_.size() == 1, "finished workers joined and removed");
    CHECK(mgr.finishedWorkers_.empty(), "finished ids cleared after reap");
    CHECK(mgr.workers_[0].joinable(), "live worker still joinable");
    mgr.reapWorkers();
    CHECK(mgr.workers_.size() == 1, "live worker not reaped while running");

    {
      std::lock_guard<std::mutex> lk(m);
      release = true;
    }
    cv.notify_all();
    mgr.stop();
  }

  std::fprintf(stdout, "passed=%d failed=%d\n", g_passed, g_failed);
  return g_failed == 0 ? 0 : 1;
}
