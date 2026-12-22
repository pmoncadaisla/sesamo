package com.maspassword.app.net

import com.maspassword.core.ApiModels
import com.maspassword.core.CodedError
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL

class ApiException(
    override val code: String,
    message: String,
    val httpStatus: Int = 0,
) : Exception(message), CodedError {
    val isUnauthorized: Boolean get() = httpStatus == 401
}

/**
 * Dependency-free HTTP client on HttpURLConnection (GET/POST/PUT/DELETE).
 * Never follows redirects so SSO/IAP proxies surface clearly.
 */
class ApiClient(baseUrl: String, private val bearerToken: String? = null) {

    private val base = baseUrl.trimEnd('/')

    fun get(path: String): String = request("GET", path, null)
    fun post(path: String, jsonBody: String): String = request("POST", path, jsonBody)
    fun put(path: String, jsonBody: String): String = request("PUT", path, jsonBody)
    fun delete(path: String): String = request("DELETE", path, null)

    fun request(method: String, path: String, jsonBody: String?): String {
        val conn = (URL(base + path).openConnection() as HttpURLConnection).apply {
            requestMethod = method
            instanceFollowRedirects = false
            connectTimeout = 15_000
            readTimeout = 20_000
            if (!bearerToken.isNullOrEmpty()) {
                setRequestProperty("Authorization", "Bearer $bearerToken")
            }
            setRequestProperty("Accept", "application/json")
            // We understand has_own_key in vault listings.
            setRequestProperty("X-Sesamo-Own-Key", "1")
            if (jsonBody != null) {
                doOutput = true
                setRequestProperty("Content-Type", "application/json; charset=utf-8")
            }
        }
        try {
            if (jsonBody != null) {
                try {
                    conn.outputStream.use { it.write(jsonBody.toByteArray(Charsets.UTF_8)) }
                } catch (e: IOException) {
                    throw ApiException("NETWORK", "cannot reach $base (${e.message})")
                }
            }
            val status = try {
                conn.responseCode
            } catch (e: IOException) {
                throw ApiException("NETWORK", "cannot reach $base (${e.message})")
            }
            if (status == 204) return ""
            if (status in 300..399) {
                throw ApiException("IAP_BLOCKED", "$base redirected API call to login/HTML", status)
            }
            val body = try {
                (if (status >= 400) conn.errorStream else conn.inputStream)
                    ?.bufferedReader(Charsets.UTF_8)?.use { it.readText() } ?: ""
            } catch (e: IOException) {
                throw ApiException("NETWORK", "error reading response (${e.message})", status)
            }
            if (status >= 400) {
                val err = ApiModels.parseError(body)
                throw ApiException(err?.code ?: "HTTP_$status", err?.message ?: "HTTP $status", status)
            }
            val contentType = conn.contentType ?: ""
            if (contentType.contains("text/html", ignoreCase = true) || body.trimStart().startsWith("<")) {
                throw ApiException("IAP_BLOCKED", "$base answered with HTML instead of JSON", status)
            }
            return body
        } finally {
            conn.disconnect()
        }
    }
}
