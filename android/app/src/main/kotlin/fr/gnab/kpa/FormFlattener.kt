package fr.gnab.kpa

import android.app.assist.AssistStructure
import android.app.assist.AssistStructure.ViewNode
import android.content.pm.PackageManager
import android.view.View
import android.view.autofill.AutofillId
import java.security.MessageDigest
import uniffi.kpa_android.FlatForm
import uniffi.kpa_android.FormField
import uniffi.kpa_android.HtmlAttribute

/** A form flattened for Rust, and the ids the fields' numbers stand for. */
class Flattened(val form: FlatForm, val ids: List<AutofillId>, val certificates: List<ByteArray>)

/** The fields of one form that are read; Rust reads no more. */
private const val MAX_FIELDS = 512
private const val MAX_HINTS = 16
private const val MAX_ATTRIBUTES = 64
private const val MAX_DEPTH = 128
private const val MAX_NODES = 20_000

/**
 * Flattens what the system gives a fill request (docs/android.md § 6.2): the
 * fields that take text and are shown, each with the number by which Rust names
 * it (its place in `ids`), and the package of the app that asks with the
 * digests of its signing certificates. Only the fields of one origin are
 * kept, that of the focused one, so that a frame from another origin in the
 * page is never filled along. `null` for a structure with no such field.
 */
fun flatten(structure: AssistStructure, focused: AutofillId?, packages: PackageManager): Flattened? {
    val nodes = ArrayList<Pair<ViewNode, Origin>>()
    for (i in 0 until structure.windowNodeCount) {
        walk(structure.getWindowNodeAt(i).rootViewNode, Origin(null, null), nodes)
    }
    val text = nodes.filter { (node, _) ->
        node.autofillId != null && node.autofillType == View.AUTOFILL_TYPE_TEXT && node.visibility == View.VISIBLE
    }
    val origin = (text.firstOrNull { (node, _) -> node.autofillId == focused } ?: text.firstOrNull())?.second
        ?: return null
    val kept = text.filter { (_, it) -> it == origin }.take(MAX_FIELDS).map { it.first }
    val pkg = structure.activityComponent.packageName
    val form = FlatForm(
        packageName = pkg,
        webScheme = origin.scheme,
        webDomain = origin.domain,
        fields = kept.mapIndexed { index, node ->
            FormField(
                autofillId = index.toUInt(),
                hints = node.autofillHints?.take(MAX_HINTS) ?: emptyList(),
                inputType = node.inputType,
                attributes = node.htmlInfo?.attributes?.take(MAX_ATTRIBUTES)?.map { HtmlAttribute(it.first, it.second) }
                    ?: emptyList(),
            )
        },
    )
    return Flattened(form, kept.map { it.autofillId!! }, certificates(packages, pkg))
}

private data class Origin(val scheme: String?, val domain: String?)

// A node with no web domain of its own is of the page that its nearest ancestor with one names.
// The limits come before the work: an app or a page chooses how deep and how wide its tree is.
private fun walk(node: ViewNode, inherited: Origin, out: MutableList<Pair<ViewNode, Origin>>, depth: Int = 0) {
    if (depth > MAX_DEPTH || out.size >= MAX_NODES) return
    val origin = if (node.webDomain != null) Origin(node.webScheme, node.webDomain) else inherited
    out += node to origin
    for (i in 0 until node.childCount) walk(node.getChildAt(i), origin, out, depth + 1)
}

/** SHA-256 digests of the certificates `pkg` is signed with, or none if the system doesn't show it to kpa. */
private fun certificates(packages: PackageManager, pkg: String): List<ByteArray> = try {
    val info = packages.getPackageInfo(
        pkg,
        PackageManager.PackageInfoFlags.of(PackageManager.GET_SIGNING_CERTIFICATES.toLong()),
    )
    val signers = info.signingInfo?.apkContentsSigners ?: emptyArray()
    signers.map { MessageDigest.getInstance("SHA-256").digest(it.toByteArray()) }
} catch (_: PackageManager.NameNotFoundException) {
    // A package that isn't in the manifest's <queries> is an ordinary app.
    emptyList()
}
