@file:OptIn(kotlin.time.ExperimentalTime::class)

package com.ingroupe.verifier

import kotlinx.coroutines.withTimeout
import kotlinx.io.bytestring.ByteString
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.Uint
import org.multipaz.cbor.Nint
import org.multipaz.cbor.buildCborArray
import org.multipaz.cbor.DataItem
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.mdoc.connectionmethod.MdocConnectionMethod
import org.multipaz.mdoc.engagement.DeviceEngagement
import org.multipaz.mdoc.request.DeviceRequest
import org.multipaz.mdoc.response.DeviceResponse
import org.multipaz.mdoc.role.MdocRole
import org.multipaz.mdoc.sessionencryption.SessionEncryption
import org.multipaz.mdoc.transport.MdocTransportFactory
import org.multipaz.mdoc.transport.MdocTransportOptions
import org.multipaz.util.Constants
import org.multipaz.util.fromBase64Url

/** ISO 18013-5 reader: QR device engagement -> BLE -> encrypted DeviceRequest/DeviceResponse. */
object ProximityReader {

    suspend fun read(
        qr: String,
        kind: CredentialKind,
        scenario: Scenario,
        status: (String) -> Unit,
    ): ReadResult {
        var stage = "start"
        val st: (String) -> Unit = { stage = it; status(it) }
        try {
            return readInternal(qr, kind, scenario, st)
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Throwable) {
            throw IllegalStateException(
                "Stage: $stage\n${e::class.simpleName}: ${e.message ?: "(no message)"}\n\n" +
                    e.stackTraceToString().lines().take(14).joinToString("\n"), e)
        }
    }

    private suspend fun readInternal(
        qr: String,
        kind: CredentialKind,
        scenario: Scenario,
        status: (String) -> Unit,
    ): ReadResult {
        require(qr.startsWith("mdoc:")) { "This QR code is not an mdoc device engagement (expected mdoc:…)." }
        status("Reading device engagement…")
        val encodedEngagement = qr.removePrefix("mdoc:").fromBase64Url()
        val engagement = DeviceEngagement.fromDataItem(Cbor.decode(encodedEngagement))

        val eReaderKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val sessionTranscript: DataItem = buildCborArray {
            add(Tagged(Tagged.ENCODED_CBOR, Bstr(encodedEngagement)))
            add(Tagged(Tagged.ENCODED_CBOR, Bstr(Cbor.encode(eReaderKey.publicKey.toCoseKey().toDataItem()))))
            add(Simple.NULL)
        }
        val encodedTranscript = Cbor.encode(sessionTranscript)

        status("Preparing request…")
        val methods = MdocConnectionMethod.disambiguate(engagement.connectionMethods, MdocRole.MDOC_READER)
        val method = methods.firstOrNull() ?: error("The wallet did not offer a supported connection method.")

        val request = DeviceRequest.Builder(sessionTranscript)
            .addDocRequest(kind.docType, mapOf(kind.namespace to scenario.elements.associate { it.name to false }))
            .build()

        val transport = MdocTransportFactory.Default.createTransport(method, MdocRole.MDOC_READER, MdocTransportOptions())
        val encryption = SessionEncryption(MdocRole.MDOC_READER, eReaderKey, engagement.eDeviceKey, encodedTranscript)
        try {
            status("Connecting to the wallet over Bluetooth…")
            withTimeout(60_000) { transport.open(engagement.eDeviceKey) }
            status("Requesting ${kind.title}…")
            transport.sendMessage(encryption.encryptMessage(Cbor.encode(request.toDataItem()), null))
            status("Waiting for the holder to approve…")
            val message = withTimeout(120_000) { transport.waitForMessage() }
            val (plain, st) = encryption.decryptMessage(message)
            check(plain != null) {
                if (st == Constants.SESSION_DATA_STATUS_SESSION_TERMINATION) "The holder declined the request."
                else "The wallet ended the session without data."
            }
            runCatching {
                transport.sendMessage(encryption.encryptMessage(null, Constants.SESSION_DATA_STATUS_SESSION_TERMINATION))
            }
            status("Parsing response…")
            val response = DeviceResponse.fromDataItem(Cbor.decode(plain))
            status("Verifying signatures…")
            response.verify(sessionTranscript, AsymmetricKey.anonymous(eReaderKey), request)
            val doc = response.documents.firstOrNull { it.docType == kind.docType }
                ?: error("The wallet did not return a ${kind.title}.")
            status("Reading attributes…")
            return describe(doc, kind, scenario)
        } finally {
            runCatching { transport.close() }
            runCatching { encryption.close() }
        }
    }

    private fun describe(
        doc: org.multipaz.mdoc.response.MdocDocument,
        kind: CredentialKind,
        scenario: Scenario,
    ): ReadResult {
        val items = doc.issuerNamespaces.data[kind.namespace].orEmpty()
        val claims = scenario.elements.map { el ->
            val v = items[el.name]?.dataItem?.get("elementValue")
            when {
                v == null -> ClaimValue(el.label, "— not shared")
                el.name == "portrait" -> runCatching { ClaimValue(el.label, null, v.asBstr) }.getOrElse { ClaimValue(el.label, "(image)") }
                else -> ClaimValue(el.label, render(v))
            }
        }
        val notes = mutableListOf<String>()
        val cert = doc.issuerCertChain.certificates.firstOrNull()
        notes += "Issuer signature, digests and device signature verified."
        notes += "Issuer certificate is not checked against a trust list in this demo build."
        return ReadResult(
            docType = doc.docType,
            claims = claims,
            issuerAuthenticated = true,
            deviceAuthenticated = true,
            issuerName = cert?.subject?.name ?: "unknown issuer",
            validUntil = doc.mso.validUntil.toString(),
            notes = notes,
        )
    }

    private fun render(v: DataItem): String = runCatching {
        when (v) {
            is Tstr -> v.asTstr
            is Simple -> if (v == Simple.TRUE) "Yes" else if (v == Simple.FALSE) "No" else Cbor.toDiagnostics(v)
            is Uint, is Nint -> v.asNumber.toString()
            else -> Cbor.toDiagnostics(v)
        }
    }.getOrElse { Cbor.toDiagnostics(v) }
}
