package com.ghostdefender

object GhostNative {
    init {
        System.loadLibrary("ghost_android")
    }

    external fun checkDga(domain: String): String
    external fun checkJa3(ja3Hash: String): String
    external fun scanFile(path: String): String
}
