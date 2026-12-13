package com.yg.mipasswordsfix

import de.robv.android.xposed.IXposedHookLoadPackage
import de.robv.android.xposed.IXposedHookZygoteInit
import de.robv.android.xposed.callbacks.XC_LoadPackage

/**
 * 入口声明由 assets/xposed_init 指定。
 * 这里再加一个转发类，保证 xposed_init 里写的类名存在且实现 IXposedHookLoadPackage。
 */
class Entry : IXposedHookLoadPackage {
    private val impl = MainHook()

    override fun handleLoadPackage(lpparam: XC_LoadPackage.LoadPackageParam) {
        impl.handleLoadPackage(lpparam)
    }
}
