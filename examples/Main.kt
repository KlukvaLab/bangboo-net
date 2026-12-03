import uniffi.bangboo_net.*

fun main(args: Array<String>) {
    val url = args.getOrElse(0) { "https://quic.nginx.org/" }
    val acceptAll = args.getOrElse(1) { "false" }.toBoolean()

    val config = ClientConfig(
        verification = if (acceptAll) CertificateVerification.ACCEPT_ALL else CertificateVerification.SYSTEM,
        connectTimeoutMs = 15000u,
        requestTimeoutMs = 30000u,
        maxResponseBytes = 16u * 1024u * 1024u,
    )
    val client = H3Client(config)
    try {
        val resp = client.fetch("GET", url, listOf(), byteArrayOf())
        println("HTTP ${resp.status} via QUIC v${resp.quicVersion}, ${resp.body.size} bytes, ${resp.headers.size} headers")
        resp.headers.take(5).forEach { h ->
            println("  ${h.name}: ${h.value.decodeToString().take(60)}")
        }
        val text = resp.body.decodeToString()
        println("--- body preview ---")
        println(text.take(500))
    } catch (e: H3Exception) {
        println("H3Error: ${e.message}")
    }
}
