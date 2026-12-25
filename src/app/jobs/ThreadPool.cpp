#include "ThreadPool.hpp"

using namespace std;

namespace vault {

ThreadPool::ThreadPool(size_t workerCount) {
    for (size_t i = 0; i < workerCount; ++i) {
        workers_.emplace_back([this]() { workerLoop(); });
    }
}

ThreadPool::~ThreadPool() {
    {
        lock_guard<mutex> lock(mutex_);
        stop_ = true;
    }
    taskAvailable_.notify_all();

    for (thread& worker : workers_) {
        if (worker.joinable()) {
            worker.join();
        }
    }
}

void ThreadPool::submit(function<void()> task) {
    {
        lock_guard<mutex> lock(mutex_);
        tasks_.push(move(task));
        ++pendingTasks_;
    }
    taskAvailable_.notify_one();
}

void ThreadPool::waitAll() {
    unique_lock<mutex> lock(mutex_);
    idle_.wait(lock, [this]() { return pendingTasks_ == 0; });
}

void ThreadPool::workerLoop() {
    while (true) {
        function<void()> task;
        {
            unique_lock<mutex> lock(mutex_);
            taskAvailable_.wait(lock, [this]() { return stop_ || !tasks_.empty(); });
            if (tasks_.empty()) {
                if (stop_) {
                    return;
                }
                continue;
            }
            task = move(tasks_.front());
            tasks_.pop();
        }

        task();

        {
            lock_guard<mutex> lock(mutex_);
            --pendingTasks_;
            if (pendingTasks_ == 0) {
                idle_.notify_all();
            }
        }
    }
}

} // namespace vault
