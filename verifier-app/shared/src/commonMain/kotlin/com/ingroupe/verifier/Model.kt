package com.ingroupe.verifier

/** A data element that a verification scenario asks the wallet for. */
data class Element(val name: String, val label: String)

/** An in-person use case, mirroring the use cases of the online relying parties. */
data class Scenario(
    val id: String,
    val title: String,
    val description: String,
    val elements: List<Element>,
)

/** The credential types the proximity verifier can read (mdoc only). */
data class CredentialKind(
    val id: String,
    val title: String,
    val subtitle: String,
    val docType: String,
    val namespace: String,
    val scenarios: List<Scenario>,
)

object Catalog {
    val pid = CredentialKind(
        id = "pid", title = "Person Identification Data (PID)",
        subtitle = "EU digital identity · mdoc",
        docType = "eu.europa.ec.eudi.pid.1", namespace = "eu.europa.ec.eudi.pid.1",
        scenarios = listOf(
            Scenario("age", "Age check", "Counter or venue check: confirm the holder is 18 or older without learning anything else.",
                listOf(Element("age_over_18", "Aged 18 or over"))),
            Scenario("identity", "Identity verification", "Desk check-in: name, date of birth and nationality.",
                listOf(Element("family_name", "Family name"), Element("given_name", "Given name"),
                    Element("birth_date", "Date of birth"), Element("nationality", "Nationality"),
                    Element("document_number", "Document number"), Element("expiry_date", "Expiry date"))),
        ),
    )
    val mdl = CredentialKind(
        id = "mdl", title = "Mobile Driving Licence (mDL)",
        subtitle = "ISO 18013-5 · mdoc",
        docType = "org.iso.18013.5.1.mDL", namespace = "org.iso.18013.5.1",
        scenarios = listOf(
            Scenario("rental", "Car rental desk", "Pick-up desk: holder, licence number, validity and driving privileges.",
                listOf(Element("family_name", "Family name"), Element("given_name", "Given name"),
                    Element("birth_date", "Date of birth"), Element("document_number", "Licence number"),
                    Element("issue_date", "Issue date"), Element("expiry_date", "Expiry date"),
                    Element("issuing_country", "Issuing country"), Element("driving_privileges", "Driving privileges"),
                    Element("portrait", "Portrait"))),
            Scenario("roadside", "Roadside check", "Minimal check: licence validity and privileges.",
                listOf(Element("family_name", "Family name"), Element("given_name", "Given name"),
                    Element("expiry_date", "Expiry date"), Element("driving_privileges", "Driving privileges"),
                    Element("portrait", "Portrait"))),
        ),
    )
    val ehic = CredentialKind(
        id = "ehic", title = "European Health Insurance Card (EHIC)",
        subtitle = "Health insurance · mdoc",
        docType = "eu.europa.ec.eudi.ehic.1", namespace = "eu.europa.ec.eudi.ehic.1",
        scenarios = listOf(
            Scenario("checkin", "Clinic check-in", "Reception: confirm insurance coverage and period.",
                listOf(Element("personal_administrative_number", "Personal administrative number"),
                    Element("issuing_authority", "Issuing authority"), Element("issuing_country", "Issuing country"),
                    Element("starting_date", "Coverage start"), Element("ending_date", "Coverage end"),
                    Element("date_of_expiry", "Card expiry"))),
            Scenario("pharmacy", "Pharmacy", "Counter check: card validity only.",
                listOf(Element("personal_administrative_number", "Personal administrative number"),
                    Element("ending_date", "Coverage end"), Element("date_of_expiry", "Card expiry"))),
        ),
    )
    val all = listOf(pid, mdl, ehic)
}

data class ClaimValue(val label: String, val text: String?, val image: ByteArray? = null)

data class ReadResult(
    val docType: String,
    val claims: List<ClaimValue>,
    val issuerAuthenticated: Boolean,
    val deviceAuthenticated: Boolean,
    val issuerName: String,
    val validUntil: String,
    val notes: List<String>,
)
