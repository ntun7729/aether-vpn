package com.aether.vpn

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class BootReceiverTest {
    @Test
    fun updateRestoresOnlyAnExistingConnection() {
        assertFalse(shouldStartAfterBroadcast(isBoot = false, autoConnectBoot = true, wasConnected = false))
        assertTrue(shouldStartAfterBroadcast(isBoot = false, autoConnectBoot = false, wasConnected = true))
    }

    @Test
    fun bootHonorsOnlyTheBootPreference() {
        assertFalse(shouldStartAfterBroadcast(isBoot = true, autoConnectBoot = false, wasConnected = true))
        assertTrue(shouldStartAfterBroadcast(isBoot = true, autoConnectBoot = true, wasConnected = false))
    }
}
