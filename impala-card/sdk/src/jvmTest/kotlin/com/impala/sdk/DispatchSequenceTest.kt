package com.impala.sdk

import com.impala.jcardsim.jc31.CardPlatform
import com.impala.simulator.SimulatorBibo
import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.test.fail

/**
 * Replays the fleet's plaintext dispatch sequence
 * (`scardutil/impala-dispatch.md`) on the simulated card models, so the
 * answers that file expects of every card OS are the ones this applet gives.
 * scardutil itself is not part of this build; this test reads the same file
 * and sends the same `Send APDU` steps (install and delete steps are skipped,
 * as scardutil skips them on a simulator target). `data` is matched the way
 * scardutil matches it: the response data contains the given bytes.
 */
class DispatchSequenceTest {
    private data class Step(val number: Int, val apdu: ByteArray, val sw: Int, val data: String?)

    private fun root(): File {
        System.getProperty("impala.card.root")?.let { return File(it) }
        var dir: File? = File(System.getProperty("user.dir")).absoluteFile
        repeat(4) {
            if (dir != null && File(dir, "scardutil/impala-dispatch.md").isFile) return dir!!
            dir = dir?.parentFile
        }
        fail("cannot locate impala-card root from ${System.getProperty("user.dir")}")
    }

    private val stepRe = Regex("""^(\d+)\. Send APDU `([0-9A-Fa-f]+)` expect `([0-9A-Fa-f]{4})`(?: data `([0-9A-Fa-f]+)`)?\s*$""")

    private val steps: List<Step> = File(root(), "scardutil/impala-dispatch.md").readLines().mapNotNull { line ->
        stepRe.find(line)?.let { m ->
            Step(
                m.groupValues[1].toInt(),
                m.groupValues[2].chunked(2).map { it.toInt(16).toByte() }.toByteArray(),
                m.groupValues[3].toInt(16),
                m.groupValues[4].lowercase().takeIf { it.isNotEmpty() }
            )
        }
    }

    /** The steps a card of [platform] with CAP [variant] answers differently, with what it answered. */
    private fun run(platform: CardPlatform, variant: String): Map<Int, String> {
        val bibo = SimulatorBibo(ed25519 = variant, platform = platform)
        val differences = LinkedHashMap<Int, String>()
        for (step in steps) {
            val resp = bibo.transceive(step.apdu)
            val sw = swOf(resp)
            val data = resp.copyOfRange(0, resp.size - 2).joinToString("") { "%02x".format(it) }
            if (sw != step.sw || (step.data != null && !data.contains(step.data))) {
                differences[step.number] = "%04X".format(sw) + (if (step.data != null) " " + data.take(16) else "")
            }
        }
        return differences
    }

    @Test
    fun `the sequence is the one the document describes`() {
        // 33 numbered steps, 30 of them APDUs (the other three install and delete the CAP).
        assertEquals(30, steps.size)
        assertEquals((3..32).toList(), steps.map { it.number })
        // GET_VERSION says 0.5; the engine check is step 25 and the P-384 check steps 27 to 29.
        assertEquals("00000005", steps.first().data)
        assertEquals("0037000000", steps.single { it.number == 25 }.apdu.joinToString("") { "%02x".format(it) })
        assertEquals("01080500", steps.single { it.number == 27 }.data)
    }

    @Test
    fun `both hardware classes answer every step as written`() {
        assertEquals(emptyMap(), run(CardPlatform.JC305, "soft"), "default CAP on a JavaCard 3.0.5 card")
        assertEquals(emptyMap(), run(CardPlatform.JC32, "native"), "native CAP on a JavaCard 3.2 card")
        assertEquals(emptyMap(), run(CardPlatform.JC32_PER_CURVE, "native"))
        assertEquals(emptyMap(), run(CardPlatform.JC31, "soft"))
    }

    @Test
    fun `a card that lacks a piece differs in exactly the steps that check it`() {
        // No P-384: after INITIALIZE the policy byte has no bit 08 and GET_AUTH_KEY answers 623D.
        val noP384 = run(CardPlatform.JC305_NO_P384, "soft")
        assertEquals(setOf(27, 28, 29), noP384.keys, noP384.toString())
        assertTrue(noP384[27]!!.startsWith("9000 01000500"), noP384.toString())
        assertEquals("623D", noP384[28])
        assertEquals("623D", noP384[29])
        assertEquals(noP384, run(CardPlatform.JC32_NO_P384, "native"))
        // No Stellar key (the engine's ECDH is missing, or the CAP has no engine): steps 24 and 25, and nothing about P-384.
        val legacy = run(CardPlatform.JC305_NO_XY, "soft")
        assertEquals(setOf(24, 25), legacy.keys, legacy.toString())
        assertTrue(legacy[24]!!.startsWith("9000 0109"), legacy.toString())
        assertEquals("623C", legacy[25])
        assertEquals(legacy.keys, run(CardPlatform.JC305, "none").keys)
    }
}
