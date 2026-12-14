// ----------------------------------------------------------------------------
// AUTOFILL & PII SCANNER (Autofill logs)
// Autofill is a full identity profile, not only emails.
// Values are never stored: only field type, counts, flags and salted hashes.
// ----------------------------------------------------------------------------

use crate::shannon::hash_with_salt;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, rustler::NifUnitEnum)]
pub enum AutofillFieldType {
    Email,
    Username,
    FullName,
    Phone,
    StreetAddress,
    City,
    StateRegion,
    PostalCode,
    Company,
    GovernmentId,
    PaymentName,
    BillingAddress,
    SearchTerm,
    NumericValue,
    DecimalValue,
    DateExpiry,
    Handle,
    FreeText,
    Unknown,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize, rustler::NifMap)]
pub struct AutofillSummary {
    pub extracted_emails: Vec<String>,
    pub has_corporate_email: bool,
    pub total_entries: usize,
    pub email_count: usize,
    pub username_count: usize,
    pub full_name_count: usize,
    pub phone_count: usize,
    pub address_count: usize,
    pub government_id_count: usize,
    pub payment_identity_count: usize,
    pub search_term_count: usize,
    pub company_count: usize,
    pub date_expiry_count: usize,
    pub unknown_count: usize,
    pub has_phone: bool,
    pub has_address: bool,
    pub has_government_id: bool,
    pub has_payment_identity: bool,
    pub profile_completeness_score: u8,
    pub value_hashes: Vec<String>,
}

fn field_type_from_label(label: &str) -> Option<AutofillFieldType> {
    let l = label.to_lowercase();
    if l.contains("name_on_card") || l.contains("cardholdername") || l.contains("billingname") {
        return Some(AutofillFieldType::PaymentName);
    }
    if l.contains("cardexpiry") {
        return Some(AutofillFieldType::DateExpiry);
    }
    if l.contains("billingaddress") || l.contains("billinglocality") {
        return Some(AutofillFieldType::BillingAddress);
    }
    if l.contains("billingpostalcode") || l == "zip" {
        return Some(AutofillFieldType::PostalCode);
    }
    if l.contains("userloginid") || l.contains("identifier") {
        return Some(AutofillFieldType::Username);
    }
    if l.contains("txtmail") {
        return Some(AutofillFieldType::Email);
    }
    if l.contains("searchinput") || l.contains("urlsearchinput") || l.contains("keyword") {
        return Some(AutofillFieldType::SearchTerm);
    }
    if l == "street" || l == "streetline2" {
        return Some(AutofillFieldType::StreetAddress);
    }
    if l.contains("billing_address") {
        return Some(AutofillFieldType::BillingAddress);
    }
    if l.contains("email") {
        return Some(AutofillFieldType::Email);
    }
    if l.contains("username") || l.contains("user_name") {
        return Some(AutofillFieldType::Username);
    }
    if l.contains("phone") {
        return Some(AutofillFieldType::Phone);
    }
    if l.contains("postal") {
        return Some(AutofillFieldType::PostalCode);
    }
    if l.contains("city") {
        return Some(AutofillFieldType::City);
    }
    if l.contains("state") || l.contains("region") {
        return Some(AutofillFieldType::StateRegion);
    }
    if l.contains("address") || l.contains("street") {
        return Some(AutofillFieldType::StreetAddress);
    }
    if l.contains("company") {
        return Some(AutofillFieldType::Company);
    }
    if l.contains("search") {
        return Some(AutofillFieldType::SearchTerm);
    }
    if l.contains("first_name") || l.contains("last_name") || l.ends_with("name") {
        return Some(AutofillFieldType::FullName);
    }
    None
}

fn field_type_from_value(value: &str) -> AutofillFieldType {
    let v = value.trim();
    if v.contains('@') && v.contains('.') {
        return AutofillFieldType::Email;
    }
    let digits: String = v.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() == v.len() && (digits.len() == 10 || digits.len() == 11) {
        return AutofillFieldType::Phone;
    }
    if v.split_whitespace().count() >= 2 {
        return AutofillFieldType::FreeText;
    }
    AutofillFieldType::Unknown
}

pub fn parse_autofill(content: &str, salt: &str, corporate_domain: &str) -> AutofillSummary {
    let mut summary = AutofillSummary::default();
    let mut emails = HashSet::new();
    let mut hashes = HashSet::new();

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        summary.total_entries += 1;

        let (label, value) = match trimmed.split_once(char::is_whitespace) {
            Some((first, rest)) if first.contains('$') || first.contains('[') || first.contains('_') || first.chars().any(|c| c.is_ascii_alphabetic()) => {
                (first, rest.trim())
            }
            _ => ("", trimmed),
        };

        let field_type = field_type_from_label(label)
            .unwrap_or_else(|| field_type_from_value(value));

        match field_type {
            AutofillFieldType::Email => summary.email_count += 1,
            AutofillFieldType::Username => summary.username_count += 1,
            AutofillFieldType::FullName => summary.full_name_count += 1,
            AutofillFieldType::Phone => {
                summary.phone_count += 1;
                summary.has_phone = true;
            }
            AutofillFieldType::StreetAddress
            | AutofillFieldType::City
            | AutofillFieldType::StateRegion
            | AutofillFieldType::PostalCode
            | AutofillFieldType::BillingAddress => {
                summary.address_count += 1;
                summary.has_address = true;
            }
            AutofillFieldType::GovernmentId => {
                summary.government_id_count += 1;
                summary.has_government_id = true;
            }
            AutofillFieldType::PaymentName => {
                summary.payment_identity_count += 1;
                summary.has_payment_identity = true;
            }
            AutofillFieldType::SearchTerm => summary.search_term_count += 1,
            AutofillFieldType::Company => summary.company_count += 1,
            AutofillFieldType::DateExpiry => summary.date_expiry_count += 1,
            AutofillFieldType::Unknown => summary.unknown_count += 1,
            _ => {}
        }

        for word in trimmed.split_whitespace() {
            if word.contains('@') && word.contains('.') {
                let clean = word.trim_matches(|c: char| {
                    !c.is_alphanumeric() && c != '@' && c != '.' && c != '_' && c != '-'
                });
                if clean.contains('@') {
                    if !corporate_domain.is_empty() && clean.ends_with(corporate_domain) {
                        summary.has_corporate_email = true;
                    }
                    emails.insert(clean.to_string());
                }
            }
        }

        hashes.insert(hash_with_salt(value, salt));
    }

    summary.extracted_emails = emails
        .iter()
        .map(|_| "[REDACTED_PRIVACY_BY_DESIGN]".to_string())
        .collect();
    summary.value_hashes = hashes.into_iter().collect();

    let present = [
        summary.email_count > 0,
        summary.username_count > 0,
        summary.full_name_count > 0,
        summary.has_phone,
        summary.has_address,
        summary.has_government_id,
        summary.has_payment_identity,
    ];
    let present_count = present.iter().filter(|p| **p).count();
    summary.profile_completeness_score = (present_count * 100 / present.len()) as u8;

    summary
}
