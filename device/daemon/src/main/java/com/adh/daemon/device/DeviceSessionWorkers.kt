package com.adh.daemon.device

import java.util.concurrent.SynchronousQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit

/** Persistent idle readers are not execution slots. Accepted sockets never queue indefinitely. */
internal fun deviceSessionWorkers() = ThreadPoolExecutor(0, 16, 30, TimeUnit.SECONDS, SynchronousQueue(),
    java.util.concurrent.ThreadFactory { task -> Thread(task, "adh-device-session").apply { isDaemon = true } })
