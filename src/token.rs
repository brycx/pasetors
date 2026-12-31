use crate::alloc::string::ToString;
#[cfg(feature = "std")]
use crate::claims::Claims;
use crate::common;
use crate::errors::Error;
#[cfg(feature = "std")]
use crate::footer::Footer;
use crate::token::private::Purpose;
use crate::version::private::Version;
use alloc::string::String;
use alloc::vec::Vec;
use core::convert::TryFrom;
use core::marker::PhantomData;

pub(crate) mod private {
    use super::Error;
    use crate::version::private::Version;

    // Inside private module to prevent users from implementing this themself.

    /// Purpose (`local`/`public`) of a token, given a version `V`.
    pub trait Purpose<V: Version> {
        /// Validate the header for a given version and purpose for some token.
        fn validate_header(token: &str) -> Result<(), Error>;
        /// Validate the tokens raw (decoded base64)
        /// message length for a given version and purpose for some token.
        fn validate_token_message_len(message: &[u8]) -> Result<(), Error>;
        /// Parse the raw payload of a token. Either the ciphertext or the message that was signed.
        /// The length **MUST** have been verified beforehand.
        fn parse_raw_payload(message: &[u8]) -> &[u8];
    }
}

#[derive(Debug, PartialEq, Eq, Clone)]
/// A public token.
pub struct Public;

#[derive(Debug, PartialEq, Eq, Clone)]
/// A local token.
pub struct Local;

impl<V: Version> Purpose<V> for Public {
    fn validate_header(token: &str) -> Result<(), Error> {
        if token.is_empty() || !token.starts_with(V::PUBLIC_HEADER) {
            return Err(Error::TokenFormat);
        }

        Ok(())
    }

    fn validate_token_message_len(message: &[u8]) -> Result<(), Error> {
        if message.len() <= V::PUBLIC_SIG {
            // Empty payload encrypted. Disallowed by PASETO
            return Err(Error::TokenFormat);
        }

        Ok(())
    }

    fn parse_raw_payload(message: &[u8]) -> &[u8] {
        debug_assert!(message.len() > V::PUBLIC_SIG);
        let end = message.len().saturating_sub(V::PUBLIC_SIG);
        message.get(..end).unwrap_or_default()
    }
}

impl<V: Version> Purpose<V> for Local {
    fn validate_header(token: &str) -> Result<(), Error> {
        if token.is_empty() || !token.starts_with(V::LOCAL_HEADER) {
            return Err(Error::TokenFormat);
        }

        Ok(())
    }

    fn validate_token_message_len(message: &[u8]) -> Result<(), Error> {
        if message.len() <= V::LOCAL_NONCE.saturating_add(V::LOCAL_TAG) {
            // Empty payload encrypted. Disallowed by PASETO
            return Err(Error::TokenFormat);
        }

        Ok(())
    }

    fn parse_raw_payload(message: &[u8]) -> &[u8] {
        debug_assert!(message.len() > V::LOCAL_TAG.saturating_add(V::LOCAL_NONCE));
        let end = message.len().saturating_sub(V::LOCAL_TAG);
        message.get(V::LOCAL_NONCE..end).unwrap_or_default()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(
    feature = "serde",
    derive(serde_derive::Serialize, serde_derive::Deserialize)
)]
/// A [`TrustedToken`] is returned by either a `verify()` or `decrypt()` operation and represents
/// a validated token.
///
/// It represents a authenticated and non-tampered token. It **does not** validate additional things,
/// such as claims that may be within the token payload itself. These must still be validated separately.
///
/// However, using the [`crate::public`] and [`crate::local`] API will automatically handle claims
/// validation. Any validated claims may be retrieved with [`TrustedToken::payload_claims()`].
pub struct TrustedToken {
    header: String,
    // PASETO requires the payload to be valid JSON in UTF-8, so we say String for UTF-8.
    payload: String,
    #[cfg(feature = "std")]
    #[cfg_attr(feature = "serde", serde(default))]
    // If std is available, we also keep claims as JSON.
    payload_claims: Option<Claims>,
    #[cfg_attr(
        feature = "serde",
        serde(skip_serializing_if = "Vec::is_empty", default)
    )]
    footer: Vec<u8>,
    #[cfg_attr(
        feature = "serde",
        serde(skip_serializing_if = "Vec::is_empty", default)
    )]
    implicit_assert: Vec<u8>,
}

impl TrustedToken {
    pub(crate) fn _new(
        header: &str,
        payload: &[u8],
        footer: &[u8],
        implicit_assert: &[u8],
    ) -> Result<Self, Error> {
        Ok(Self {
            header: header.to_string(),
            payload: String::from_utf8(payload.to_vec()).map_err(|_| Error::PayloadInvalidUtf8)?,
            #[cfg(feature = "std")]
            payload_claims: None,
            footer: footer.to_vec(),
            implicit_assert: implicit_assert.to_vec(),
        })
    }

    /// Get the header that is used for this token.
    pub fn header(&self) -> &str {
        &self.header
    }

    /// Get the payload that is used for this token.
    pub fn payload(&self) -> &str {
        &self.payload
    }

    #[cfg(feature = "std")]
    #[cfg_attr(docsrs, doc(cfg(feature = "std")))]
    /// Return the optional and validated [`Claims`] parsed from the tokens payload.
    ///
    /// - `None`: If no [`Claims`] have been parsed or validated.
    /// - `Some`: If some [`Claims`] have been parsed **AND** validated.
    ///
    /// [`Claims`]: crate::claims::Claims
    pub fn payload_claims(&self) -> Option<&Claims> {
        match &self.payload_claims {
            Some(claims) => Some(claims),
            None => None,
        }
    }

    #[cfg(all(feature = "std", feature = "v6"))]
    /// Set the payload claims **AFTER HAVING VALIDATED THEM**.
    pub(crate) fn set_payload_claims(&mut self, claims: Claims) {
        self.payload_claims = Some(claims);
    }

    /// Get the footer used to create the token.
    ///
    /// Empty if `None` was used during creation.
    pub fn footer(&self) -> &[u8] {
        &self.footer
    }

    /// Get the implicit assertion used to create the token.
    ///
    /// Empty if `None` was used during creation.
    /// If token was created using `V2`, then it will always be empty.
    pub fn implicit_assert(&self) -> &[u8] {
        &self.implicit_assert
    }
}

#[cfg(feature = "std")]
impl TryFrom<&TrustedToken> for Footer {
    type Error = Error;

    fn try_from(value: &TrustedToken) -> Result<Self, Self::Error> {
        if value.footer.is_empty() {
            return Err(Error::FooterParsing);
        }

        let mut footer = Footer::new();
        footer.parse_bytes(value.footer())?;

        Ok(footer)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde_derive::Serialize))]
/// [`UntrustedToken`] can parse PASETO tokens in order to extract individual parts of it.
///
/// A use-case for this would be parsing the tokens footer, if this is not known before receiving it. Then,
/// the footer can be used during verification/decryption of the token itself.
///
/// This type should only be used in order to verify the validity of a token.
///
/// __WARNING__: Anything returned by this type should be treated as **UNTRUSTED** until the token
/// has been verified.
pub struct UntrustedToken<T, V> {
    message: Vec<u8>,
    footer: Vec<u8>,
    #[cfg_attr(feature = "serde", serde(skip))]
    phantom_t: PhantomData<T>,
    #[cfg_attr(feature = "serde", serde(skip))]
    phantom_v: PhantomData<V>,
}

#[cfg(feature = "serde")]
#[cfg_attr(docsrs, doc(cfg(feature = "serde")))]
impl<'de, T: Purpose<V>, V: Version> serde::Deserialize<'de> for UntrustedToken<T, V> {
    /// Deserialization applies the same minimum-length validation as parsing a token string.
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(serde_derive::Deserialize)]
        struct Raw {
            message: Vec<u8>,
            footer: Vec<u8>,
        }

        let raw = <Raw as serde::Deserialize>::deserialize(deserializer)?;
        T::validate_token_message_len(&raw.message)
            .map_err(|_| serde::de::Error::custom("invalid token message length"))?;

        Ok(Self {
            message: raw.message,
            footer: raw.footer,
            phantom_t: PhantomData,
            phantom_v: PhantomData,
        })
    }
}

impl<T: Purpose<V>, V: Version> TryFrom<&str> for UntrustedToken<T, V> {
    type Error = Error;

    /// This fails if `value` is not a PASETO token or it has invalid base64 encoding.
    fn try_from(value: &str) -> Result<Self, Self::Error> {
        T::validate_header(value)?;

        let parts_split = value.split('.').collect::<Vec<&str>>();
        let (payload, footer) = match parts_split.as_slice() {
            [_, _, payload] => (*payload, None),
            [_, _, payload, footer] => (*payload, Some(*footer)),
            _ => return Err(Error::TokenFormat),
        };
        if payload.is_empty() {
            // Empty payload entirely
            return Err(Error::TokenFormat);
        }
        if footer.is_some_and(str::is_empty) {
            // Footer cannot be empty if present
            return Err(Error::TokenFormat);
        }

        let m_raw = common::decode_b64(payload)?;
        T::validate_token_message_len(&m_raw)?;

        Ok(Self {
            message: m_raw,
            footer: match footer {
                Some(footer) => common::decode_b64(footer)?,
                None => Vec::<u8>::new(),
            },
            phantom_t: PhantomData,
            phantom_v: PhantomData,
        })
    }
}

impl<T: Purpose<V>, V: Version> core::str::FromStr for UntrustedToken<T, V> {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::try_from(value)
    }
}

impl<T: Purpose<V>, V: Version> TryFrom<&String> for UntrustedToken<T, V> {
    type Error = Error;

    /// This fails if `value` is not a PASETO token or it has invalid base64 encoding.
    fn try_from(value: &String) -> Result<Self, Self::Error> {
        Self::try_from(value.as_str())
    }
}

impl<T: Purpose<V>, V: Version> UntrustedToken<T, V> {
    /// Return untrusted message of this [`UntrustedToken`].
    /// If it is a [`Local`] token, this is the encrypted message with nonce and tag.
    /// If it is a [`Public`] token, the signature is included.
    pub fn untrusted_message(&self) -> &[u8] {
        &self.message
    }

    /// Return untrusted payload only of this [`UntrustedToken`]'s message body.
    /// If it is a [`Local`] token, this is the encrypted message sans nonce and tag.
    /// If it is a [`Public`] token, the signature is not included.
    pub fn untrusted_payload(&self) -> &[u8] {
        T::parse_raw_payload(self.untrusted_message())
    }

    /// Return untrusted footer of this [`UntrustedToken`].
    /// Empty if there was no footer in the token.
    pub fn untrusted_footer(&self) -> &[u8] {
        &self.footer
    }
}

#[cfg(test)]
#[cfg(all(
    feature = "v2",
    feature = "v3",
    feature = "v4",
    feature = "v5",
    feature = "v6"
))]
mod tests_untrusted {
    use super::*;
    use crate::common::encode_b64;
    use crate::errors::Error;
    use crate::version::private::Version;
    use crate::{version2::V2, version3::V3, version4::V4, version5::V5, version6::V6};
    use core::str::FromStr;

    const V2_PUBLIC_TOKEN: &str = "v2.public.eyJkYXRhIjoidGhpcyBpcyBhIHNpZ25lZCBtZXNzYWdlIiwiZXhwIjoiMjAxOS0wMS0wMVQwMDowMDowMCswMDowMCJ9flsZsx_gYCR0N_Ec2QxJFFpvQAs7h9HtKwbVK2n1MJ3Rz-hwe8KUqjnd8FAnIJZ601tp7lGkguU63oGbomhoBw.eyJraWQiOiJ6VmhNaVBCUDlmUmYyc25FY1Q3Z0ZUaW9lQTlDT2NOeTlEZmdMMVc2MGhhTiJ9";
    const V2_LOCAL_TOKEN: &str = "v2.local.5K4SCXNhItIhyNuVIZcwrdtaDKiyF81-eWHScuE0idiVqCo72bbjo07W05mqQkhLZdVbxEa5I_u5sgVk1QLkcWEcOSlLHwNpCkvmGGlbCdNExn6Qclw3qTKIIl5-zSLIrxZqOLwcFLYbVK1SrQ.eyJraWQiOiJ6VmhNaVBCUDlmUmYyc25FY1Q3Z0ZUaW9lQTlDT2NOeTlEZmdMMVc2MGhhTiJ9";
    const V3_PUBLIC_TOKEN: &str = "v3.public.eyJkYXRhIjoidGhpcyBpcyBhIHNpZ25lZCBtZXNzYWdlIiwiZXhwIjoiMjAyMi0wMS0wMVQwMDowMDowMCswMDowMCJ9ZWrbGZ6L0MDK72skosUaS0Dz7wJ_2bMcM6tOxFuCasO9GhwHrvvchqgXQNLQQyWzGC2wkr-VKII71AvkLpC8tJOrzJV1cap9NRwoFzbcXjzMZyxQ0wkshxZxx8ImmNWP.eyJraWQiOiJkWWtJU3lseFFlZWNFY0hFTGZ6Rjg4VVpyd2JMb2xOaUNkcHpVSEd3OVVxbiJ9";
    const V4_PUBLIC_TOKEN: &str = "v4.public.eyJkYXRhIjoidGhpcyBpcyBhIHNpZ25lZCBtZXNzYWdlIiwiZXhwIjoiMjAyMi0wMS0wMVQwMDowMDowMCswMDowMCJ9v3Jt8mx_TdM2ceTGoqwrh4yDFn0XsHvvV_D0DtwQxVrJEBMl0F2caAdgnpKlt4p7xBnx1HcO-SPo8FPp214HDw.eyJraWQiOiJ6VmhNaVBCUDlmUmYyc25FY1Q3Z0ZUaW9lQTlDT2NOeTlEZmdMMVc2MGhhTiJ9";
    const V4_LOCAL_TOKEN: &str = "v4.local.32VIErrEkmY4JVILovbmfPXKW9wT1OdQepjMTC_MOtjA4kiqw7_tcaOM5GNEcnTxl60WkwMsYXw6FSNb_UdJPXjpzm0KW9ojM5f4O2mRvE2IcweP-PRdoHjd5-RHCiExR1IK6t4x-RMNXtQNbz7FvFZ_G-lFpk5RG3EOrwDL6CgDqcerSQ.eyJraWQiOiJ6VmhNaVBCUDlmUmYyc25FY1Q3Z0ZUaW9lQTlDT2NOeTlEZmdMMVc2MGhhTiJ9";

    const V5_PUBLIC_TOKEN: &str = "v5.public.eyJkYXRhIjoidGhpcyBpcyBhIHNlY3JldCBtZXNzYWdlIn03imIslrfOf4ztyE6-apoHXvNIq27P6PYDKA7PJ6NpkQ0iRWL-txM9u-3qKq3RmbTd3ODZknQiAbeKkcpg6OruvklVZ4vBtNuij_bi0Kmp1YbXQOd6vy5uPbUc8PEVvmOWXxx3H308XNs2GMn7sYj1itYXggOz0PZwvpFTIkYkidLisQl4_3OQdl9Okn7Nt94ZHoqjXP5i9mKF9pbHjs4cFcdaZf0WX3SivBwTY2AOdbw8wcc39pK0yF3szIsLwBW6Dtq0HgwObBxrIumTDaU_HwgQM2hgPfsyB_dCAJXngxhVICYxrUiBf5Aij7frorru-2vE1K3i4fr6jajKUvldVgdScp_ZTI3CN7iCHDXjRZfIVQWf9Mpk1KYXPo36XzFl3jxjLN3LUd8nKVDuqjaeIgmUCHwFQLvJOfSD1bAj5xwFB5OzeBq_4Br7iIox1I3OnEkLPQvkt6oQjIFQHOoB9BxqXSRjtbpzag1qdX8WRVQPK1r50qtmaPsXD7kQibkh9wxOTpKpxnwtwwgEofNGy9Om7jUzAKA8o1Lps40hq0t5JXyEM323SlN0psG05XwGOCEodK-2sdVvXiUQXTH3h96Zg7lwzyycusKib8zOmfRRqkb8GoG1ETmkfNzEe1ti3XX4EPTJQS-XUOwGvk88mK8epyPi95dvxlSbQkR2sHp81YWqb7ZUKfWPVmlCe48dbIckHmxZgpQXcryWP2vr-mNC8ReUGvKTnC23B8gHNSLNbx4pX867sdSwibeSBfSi2tjZ9KLl3WXZ6A5n1lGhG7Xb4I0sJKBNU5Oyk2RckZAxWA5zUyh5paLCMTbsp2sMbYGoH20YnoSyZWiK_-jsO0TajlADefo4ArtGK1uz_pVLhzLhvy3LD7BS9eGaftkBEMilR-X5yE47o7lSEe0xeEBZcHVi6lcClqmrzglcytoDfT9mNlcJG2zA3HdD0KjAKuJMMM0pLkBwsFXOIfVFfZNeGDx_tMQFa8PVFqosZh0gWXfaBTTkXh0CS2Ae7G8aUXQ9ftDWudV805pmvyydNuSx4ue3_m7XwiXXnLXVE2KP3aRTmPDtfWsVQ4BT7Fk1rdL2-rOyCbKMPKzfMB4tisc573-7ea1jayUDYO7wZSvXjAr-Hir4chuungTPNSdr0EEqELReD7MkQ43r2exUy-z8YMvUkBiuE8kfxeBbqm0ZXp7sBUa_vMYMgsMdnnn3XlXG8tSzE3HCPDgUzCa_15vos1kaBoPSAirU_LYpf2cUJLrTjHQ3o7RI1z82VJOeTW6EVMkUBk9v1ndRvrbfkhnSL41TA96yIOkAs4tRs53YSyDS52eba_i111rp0Tuwd1iEwZ_9qJvonUw6Q44EqJ76iku_kiqChsowgMFdjgXQDRIYwTyBSinfqgeCGNJpCnmliwWfQrj2GOfWdI4iN0__yKOBqb2AOdZi2-wKNtBx5As4Hf4o9Wsx8hBjcsd8ybxLMFC7OW3GGG_bFE4wtA5VHRm3x2g3_m8P5Wl5YLNg20l37kVe0S_jbtrq29JUTB91YdTGYFqEZ3Glof-tEzUN3rb5ASm8XVB7YJtoMuNPS0X4Ol_A1XurXkaB9PCxGr4wTbz9ShiXXZxDpSneHnn0QlUdiugH7Znf9TAKw8cx5zmFV69spIlV0Bl5eGs37Kbw80aZCv2NREejQ88JILC030PWbhNyb-u4sAVKSBMVAVlftu4BWEYDFh8NFU0ohJf9kTgFXgs-v5abZK3y6HEs5Jnso8pR9g5CgXogmK2SFLtD5os3IECgPWrGZTx279b0mYaX9Z7CS_Ux7nhpjLQ2HgWOdOtCDz_Wg_xrXmr7hMf7P936KhGYUHCXSZ55OzUvSsr5dPsj-lGVOED86GJFFgyCL1zkyHepstjUc-jZbytgK-PAgqaM3cdidCrw2BAwR9QfjlYSu7pXd-Yi0pUlu1jtQdaDUav1I1mm92DSGcZ7Fn1y6ieYRikiPdgvgaglK7eEhFHQ7nFii8JwfRCRLZhHw5Qvm-pU6Fxvs34giq99nPpzoRjPk5IniPTLaXxHCpL7crbfokzAcVxrRgRU14Vr0ww_1pVxfMbUq9mU4iITZ0mdgapJB-6bKsZf526iLdj2kniOuPiI9iY72GFrYIjNX5ff_zl_n2kUoe2tvIiZIZW98YT6FZ6t9njVY6G1Upnv0McUB5RkfzMOx2oHWvvX4scztlJMp6e8P9GaLRpzLKnmScngTlj32zreoEt5RQW0l9VIqocYqTfpBDAy9FzrYY2gJ-yPGXCk8kqt6qYUg4IVOGLCkUeOlpkSYIqnjXgU-3Zx-RjIK4tpqFow37z1zNFqM9zeouCM7Pb7S3ynWAv-c9x0GY5vteQrONMZTpAVVKEcrcoGyTdRr-K-1WtJ89B0DQqf3sYPkETwNvtyu5-rhARpW8z1gScaX7FOU-L7hOLVLNUrpR0tDgAYukl8mHoFyii9KBbbNuXJfGGXrrD4pK-dLvTetANr2SU-aIeBn4JlRbHp3taZ2lAc2j5iXjuPhDNZjJKsMyfkOF3rG5OdGgcTv8Gx7NGq4iiCYoaZBgWB3hcBnjCj0JuBIGcAspRpPi2Cvs8P2WnVYgsGqjCk5zwVtI8hOnJ9wuRL8Xc2kcYDX4axlsQIWC2xhqqvNuyYYYZiEBGI9cM2bSYLOqUTqkY8yD2DNW8K6S0s8UlkNFu_TqRsCJj-zNQbYd_i8crIKe5arqVbITJhfQGqSn-Msx5dU5ZFRcbQZ1QQKFymuXsq7JrbuNvXpnC4_QssRXhKvCOxnGcN13uynFtyn3hkwxU9pz3YlGhXmTvjWlyvmZwI6ra-sJYqwZWA95mlJnKkuKByxJZS1ZghA7iycHeqEUMZlo9Hy0Gu_SXDQh61Lx0Qs2_U6T38sNv_zkhVqLH2YkZC_K-LrCR2SFcQi0dGrLZzpuYk-aQs1bvN37oMwfTypjEIQNd7DiqRfdgiH0bmnHJkQMANzCBH7KJPeFcwWqET6rm4eIKNeq-qYknkmBw2tARV9c_xQ2OHKnyiArDXnxt9iReaBwNhYF-M-24MSVybKY1A7rRSxaYgv2iu5Q9bOhglyAbBz2aZgvFCfTJ6ZMayv62wYXwOZP31pvWOFt9fREtBwwopWuZSop-OuY6XoetKCW-3rG7gu6svJ65GwLioDzjKahLZPhe1PcYJVkHoyPZu2NojXBWWpDBGB8fdoVXHjxh4iPpvxNYxPdWlH64uWyWZ51Lc7qXtrJR6ztvBq_sfw9OfXmpFXyd9l41QFLeWr6mctrneT3tpUiBidy8OB1lp7rjqnb72ukTXcg_CldF-hkvqYmQy2-uT5haA46z_Iu-rNUx2hzu2qDAB1ZeIZKOaAAveMizvvHKsOd33FZBDnzLDeNfcKXrAGtEIF-8tMIB1PJqpfsKT5GFn-P77NCEDK5KW6At2VVS0csd9DMhcsRA9iD2wzU5rgTNBGijMYVJTEsoYxqHFN8Z4PqK8dJGuHlpZG4xcYHItZ4v2bFwGrD7I2jr9-WXx3M46HnZ9-sksmHxrae4X4S6mwytevH6BRSYa9bqZRukg3eAwr-DWT5-TPexV1Pi9Kezc8ALUb7rEew_J4MJGPy4zyQC718DL3JWt3a2Zikh4an05dslmKZckqluWM6IvpBrkG5a_hgF9C7jI3LXTunsKQUPW4jGpKw6J4NbyPpIozg3yjrwL5BWTuYWrQhcKfcTs-GZw1_FqoeqMy3EPOGdiViQ9isyLbvHltiKBi0htJuiMt_tHpahXryCFPRXUtIuQoc6nZUs0G8QJTczffIuFuBGmAQiBhqaAEDj4_qV9k9tSmb5LHptpex4LZ8LTUUt4tPS27W7EL0LBrMcFlIbmxfRNdrb3ZQmzZHsGRu_mFEhQGYJRdxH6Nwjgyufz4Nq42KKLhnN1oXXI-zHChRBznWhOOMUfcgdmWsaY5V5SDRLVnPk0l5FMcRB3N8Zh219LpDROLnvxGlreyCpw4dh9TEoy_o-U3iFV0eh61p26vVzO-BHNydn4ZdjDRnqhLNUwfjE5ybfc-N4YKP7svtvGd1n3tu9zC4m_OuyP0d8arHt0NiJ9143JAuQNcsTjVKpRnkl-sJgWIPoMk-kdan35loT-91pZ5hotZGsIJaChfTQPsKFArl7h8pibSe8sME-5LQR9zvKh_fJvjDNAoUXTFrvyA2QLAsXxbdcnTHUt3wvHXOL6heJGVn3lAvMnAx1DorKr99_5ZT3kq5LxdNkaEQsJIqyY5VevX_P6xcPdOOnXkfWFc7ZNjCHMK_4R5VnXN5UBirkAKBx0nKDRg4LIKmgGwV1WPcOcj07XqZ9tvk4vKf9yTqP_NVoZfPwQEhKrGOvYciLpdOGjIx2IVmFCFNtuKT7D1bIrjURDlPYXMkKotzTdYfn-U-9nT01CUTyDTIXoT-_fBY3Y4qmqzn09nrZuvDqgMI_nIXIml_p2dFB97b9GJ-F0Vfx7GZrCrOQPM1Gc9EGELoSQU-FFey0h0Jv7uX2Vg2or2ZwjZnZfahYuZJX_WtJRZM4s4vdpikyPRLX0Ijx_DqVSGM7myI64vBIIuxuGit90tTRLp0xIpqVEOcvOG8de2LkTWJhQSeWSlyuT3rF0blEqQCgjsu5oe6qqOljb1jH-zErHSpzoV36lhvDJCScpdpuMJGw3sEpNJ3Wb_4bb_VJ_PThYE7P5A1ybYPCWZj4u89c3Fy54DX6pumitc3vRM4bpmFimpRP46yFqjqqosxbyHFORtxc-nEYPO_aC7YxujkFLY7uO0rHie6WJjgU5eDEapP8yuZHbOKIF9VYWiHfDbDN1ZJzy_JOUwrL9A74In9hNnkevMMxpeSGe81PPaoAa2pP57z13btUGzg-YGZd0om2g2E1p2gp8Bgq5Pn5tDCzW841KxLQxRxT_56fTfIWrurISSIumeVlNBh1n8wz3OfTeSf9hWLtHc4BmdsQaneaa8gWVuI4g9Ydgky7y3CmHiFYbC_fz9UyuSl1YFGEnhE_tLcSfrFTWITXKrdtmQh8BHFky2V4ITu6Hh4sxu7S--2D4u72SRdZzZH6OJQ9pL79xsCiojhEL2MfN8liHfroP2DPrAzsragLqjo12LBVtkCSBONrrEC9xdxnVILxxsxPFSM7lsi5bm5GpP4NflGz2fIuyO6LQYIJ7bIrYjbzr4dGSOEWrGP7JlTQrc1cSm14T9PkAzz6bh0y8i2utLJjyO_M2r5LDWM5TUemButtRh96GaNVfpezROhq6W0hOydo3ucE5U4GAD9cbnwPT397sXaMfCqUGttwWiWVQD0zhtv7u6W3Uo6kEZU8kWabOGJcXXBufEeUoaorv6IXxYbhiwpvNxggdVUxoZW9XAqudL2EJtEMH7Txwd1LvECXnoCI-EQvSCdCS9X5W9NwofRLyuCoYUS3hIlkXU5Z87Rvbwm7EgDPPYfHvp5h_hwMavWAacDHGrG4nNqnBxWBv7P4ZT52lloSVHi3qRiM1OMzOrkULugey9_CDLAnnSIuWJJCF-5dZwBvNdnjvrZJ1Z4y0MMn8Fw8xN3N7XGeOX1rSh-rqYe4aI7vAMVgpIonoV7zPPqmbAlUZ1nrSsGzbs9dtLuZFeSHcdse0XWwdQDEEPFnAhUl3vnlf-msEL9yPJrXXJJAFEqJU6h9iptK-LlWo-83c_ik6verIq7AOJhOJqdjJ_Ka0NNmVIWHwzcyD0LPrIfvVdS0smieQdcSiyf-f2RcOQ72eaU_ajSmU7o0VOHdO-f5mx_vLP2WKZe_SIPWJWQLc5SJkaJLIvKp63nib1USUZBD_-M_pw0aIfSzx1bf3NQ16w6XbHOM_pWS75xZFxo47JrI-dmN1QGQODKQjsYEzsAVEm9bn6RhPD1Uca39C5JCZHR57j9bUyZxAA7DnY5kVkAOJbg-YQ9F6Pa05kt6nKnwVwMxd4Bs4SwVHWP0lJuqcMmHxNpgi9ZXRKu4QCLlQdlEGF63cCJ81N0Y7SPmZnvHI2EeizR3ryCz77jkN_0_UW-PBxkK-qNwY8aXVThVyWebhIS8TKgFJSlilwPX3N05Vi9nh-vsRHGqBlcwTKgkWKiwuXoWGq626KVBaX2WIocXa3-MqT1hkhsbwLV55h6XjAAAAAAAAAAAAAAAAAAAAAAgQFhgjLjU7.eyJraWQiOiJ0ZXN0LWtleSJ9";
    const V5_LOCAL_TOKEN: &str = "v5.local.AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh-wjdU5zeIxLUPOs-uBsk9VkTHCgRQYBEzijVhv9SMaKwyLPcXAeqxUy8GTFTNBJ4Kd7nCzCYHoKyHF31y4rDVtfOv9f4-QpoXY6RSZ-cr3oGQOzQ.eyJraWQiOiJ0ZXN0LWtleSJ9";
    const V6_PUBLIC_TOKEN: &str = "v6.public.eyJkYXRhIjoidGhpcyBpcyBhIHNlY3JldCBtZXNzYWdlIn1cSsjKZJ0XDBfdlh1oRb0BMrHX7YHrOJ-NeexiEb2YJYp8m7gI_9Gftfw9_2VevHUerfwpVDp8Ii_164V-P88JU9gB7XzMQsmFUzx8Ib0Zh99zznx0-fLRRhOypusyvAhaioFDB1TqQIGk0O5YmheUQ0W8gqHo6vlMNvIKd8v8FVkGNk4NnwhhGWB_q3vuhez7UXec_0k-VkCljbhenqP1Efxo8FHU7X0Y5AbFOXvLSCa6wDVX70ooQ-4HIphFQwDdR1tPai_3YPM0qYoYb0CnRmt-rk_WRheobMvqb5-TGJJAGbDiW9UuuCr8XWW2TsVpSaoEwAewfP514qp9dK_kHX4YDLQgv-Q4Y6b1bDq2EHEuFZiGO1sX8U9OEPyQ_Z8K_ClfL2xg5qrgroap7sx2Yh1zD8xIM3UHqgb0yTNN-VhADG2TnO1mtvuIdQo23nWoWjifbuD6QisADpy7jhRCutOFbEoBnl0ZlHikUg9X5z5PsnjULstkLhgpRirRh8-rE5208-6xhXGY33qcHCyWhLF2HHtfm5cvtqZ0_ivMm34H8cYvnSTJRo9Y7Y28Vpu5Gt0Urnu3te8MyUH2JHojkowq1NIOr9KTpJBWx6u-JRbwvq6omtBPc3sQ539OsGGE0IYXrSpCP-UbqeNrNU1t3w6wEfi0J8RThpz4Br0HjYxe8XfMTyfDVb1AtrvHiMHghr4PUUteVI2Tq1G_p8wHhiVaj0JyBaE-uGmAltRyI4LOFwB1LCDfB08xVIWtEjA82fCjyGF5U9FUmxSI6IKQMrUElRbffgB6JBqfm68pWbnlwtMlWqUyuyZw8v0SH97yIhcJjF91HH2QVoQfDKMxYd4PU5Ct_7XJfdmunhAsm0tLrEEAJE9sKffphgASA6m39ph1EYSa1eIL2Kbq3eWutp4_v2Y_GufmYG3rUEgdcA7x92ZXhlFc8g2pEmCr62wSKlV2TlsGzqrCiYagubJpJiH8RBOJcEHB6vZIii5wY2CnHCBLCAqiO3YeZr2BnMZRKHjP_yLwt7hRh0RVGsl4ujDG8y7brYIs9fl8ThAmXc5RK_WB0hYYstdBQXkJURdnszzZ092h3OIxqTO0JXef1hRfevRdBSW3oGcmceagHEQuCTTYv3mYZbrRta1JGlwion5Kb1tIO29M2975eQYukr3bP3MHUgSSniLnFVraYX3Zxy-PUmfH0PFkSMNtQzGSACFnIHa8lcg234Hx-qhAFUtyQhmcnWDRkSuHKD4XZM2k1X1jsfz1HReVTl8uSzb1zqkEK0OD3TeX8tKiHu0AA3_UBMav0nvIG8zZ2A0c85w6xapw8cCSQaJHyQIsiQ0Yf-aoseK0Bbj4EFPzdmprHQSgCRm8YKfMBLd8iEp3FHY_8KGANIj2z2HGphLIPJ-AK7Seo52vp2g8wsaeKfyHRh6RpF3ZH-ZCcTgbUsGGd9WOdRtZnMKHS0kw2AVR2PSwat2hm1lqBWK-9cOpBlv54T4tXkYXu_vlpHFM_Eoim8rBonZjfcN12MNpXkuvpoBJZFwREp82FMY_836noogVGxVYhu3OqT3dhLGnUb3rID79k5tbZYQWL30CGru1c4_awcNffuuHIIFUGDRjJ6CgFsQm8gelCV_EW-fgA_fA37sjLwd2hQCtdo9tPYcTqARntt1A9IyOGCWpXMQTsx6lqA0s6txMt4WMUQSz35v8rFso6Km8jjIuKA6pJU4HPVfId5mDM_JUj7TLPVEP1gFXkCjPFglQEcSe25zrP8RboeU0m-kW6ZefqtPb9dS-mr6LavmlBpt40OYjfratp0z1ABuJWdEf29zSi9Xk_6fqw_z2yZkqNl9nGiToineyNL14vheImX_TGZ-6et600OAzVsiP6BgNGe2XAZF5pXYeklkqINHMvzT9X0WWPOWNps4A8nKRXt8OG7-GZFTtH9AZJKv8I3iYKKjvYjw9RCPrxc9RP-pm6sOGXLi0h_njz80jqm1vNZz3DHIo7pVY7PcnkMkne0ZaPA6lUrdMaUDaGstx9xe1z9VQbq3ndtTfab3vLehltfmBbfloHLO8MwBvx0q2Q37_8-dcx85LkBBqHlw-d45sKun7RRPEfFsGQjbI09JckhC-emcTcf3Dz6PW0uDI7lzOINf8z_tuNtpd0woKYvwcSPClNi51DqmxAirzXiid2YRKEGZnkjWCyWQOhStE05-wJtn1Eg5kQJfFDQr3twVxq9smGxzeyKtFDwi08B9m-ZLhfG0Gt-iPICAsdozWA4827XZQ7i7u_RnvsneiMyoAsYwVU84-3VTOY7ijC1y87S-x0PDuJe2Bphzjh_9aLaHSUIlFi0rF07Kr4o0N87zN4TF41hphDWd6FMnGL9DoJjeu9n_pjVjBnCf18Re7U04xze8WI8R8kQ4vmIgH7pUbNiu9idmu4EuTD4GTWzJUO9nLMm9CYhou9O5G3L1ID4WK33kMQBX--IRZ_2SagBN89jNespvfDq89rn9QwjbaPbxU_C18uyBuU5LyaUV5umW3zTTeevqPyMsk-Hllx59hxcC5i5KKmkF_vtnZeWRls_X0TDjJsGveFJ9NZfmW78tp4wOQGAYEvAZizUMB1F9JShhMo1nwZYS2FwHk8fwmvGZchTwn2DM3laq2-9vOxQO5V7JikVcBo9lgBpo_jIvJjlI_HtuV66dxMEOX-ONE4yRHxMk5sa3ee5H-l8axrMhftEjLwrEykNScF6xdN4Z0szfert3KqwkRHbOZo2So6wDG7Qzxk8xj0ZQrdNqkd6sbhQNcnHgDFOS-EcB3mRqfCxbyEedmNtgLQ1iMM_ZMc2PH2k7ZMmUS90-lYjw1w5MC13Kmq2HU3KCew6OHY80_OFR8cOBaKC5vqYOrzfpfaL3jHpC1rsKYtIBePqcPapmRKzglujYqGYwHLq01vhyzT2-UK4VQaRgstGlOEA1BwM_KykkxvsK7MRC7NA-u1fjh17LsBgS6qXjBCp5kR1_TeZHmI0_86dprXAC2S0oQVxrP6AcXqQamtsU4yyiNty9wREoE6YLf5wZH6Hn5aisHmPd4fU5DhZhnC8s9y7OvYtRXMyZ-4vIJ6UcIdhcemFPLL6NiyAQpmOFapQAeOT9BSU5QZmttjJevw8_U2Nvn6PIsP1ZcZ4iLk5zS7wsaH2F6e31_gIOerN0LDC0uNFBobG9wfYW6v8TX4eL7AAAAAAAAAAAAAAAAAAAAFiEuQQ.eyJraWQiOiJ0ZXN0LWtleSJ9";
    const V6_LOCAL_TOKEN: &str = "v6.local.AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh_SGDTXZedISBSPYmj5y6y2-w71UR-96tD6RzBfiy1KVaF_eaA9fNaHORPvvFaZdBomxlNly7l4zF4e7sF4uyyJGd92.eyJraWQiOiJ0ZXN0LWtleSJ9";

    const TOKEN_LIST: [&str; 9] = [
        V2_PUBLIC_TOKEN,
        V2_LOCAL_TOKEN,
        V3_PUBLIC_TOKEN,
        V4_LOCAL_TOKEN,
        V4_PUBLIC_TOKEN,
        V5_LOCAL_TOKEN,
        V5_PUBLIC_TOKEN,
        V6_LOCAL_TOKEN,
        V6_PUBLIC_TOKEN,
    ];

    fn test_untrusted_parse_fails(invalid: &str, expected_err: Error) {
        if invalid.starts_with(V2::LOCAL_HEADER) {
            assert_eq!(
                UntrustedToken::<Local, V2>::try_from(invalid).unwrap_err(),
                expected_err
            );
        }
        if invalid.starts_with(V2::PUBLIC_HEADER) {
            assert_eq!(
                UntrustedToken::<Public, V2>::try_from(invalid).unwrap_err(),
                expected_err
            );
        }
        if invalid.starts_with(V3::LOCAL_HEADER) {
            assert_eq!(
                UntrustedToken::<Local, V3>::try_from(invalid).unwrap_err(),
                expected_err
            );
        }
        if invalid.starts_with(V3::PUBLIC_HEADER) {
            assert_eq!(
                UntrustedToken::<Public, V3>::try_from(invalid).unwrap_err(),
                expected_err
            );
        }
        if invalid.starts_with(V4::LOCAL_HEADER) {
            assert_eq!(
                UntrustedToken::<Local, V4>::try_from(invalid).unwrap_err(),
                expected_err
            );
        }
        if invalid.starts_with(V4::PUBLIC_HEADER) {
            assert_eq!(
                UntrustedToken::<Public, V4>::try_from(invalid).unwrap_err(),
                expected_err
            );
        }
        if invalid.starts_with(V5::LOCAL_HEADER) {
            assert_eq!(
                UntrustedToken::<Local, V5>::try_from(invalid).unwrap_err(),
                expected_err
            );
        }
        if invalid.starts_with(V5::PUBLIC_HEADER) {
            assert_eq!(
                UntrustedToken::<Public, V5>::try_from(invalid).unwrap_err(),
                expected_err
            );
        }
        if invalid.starts_with(V6::LOCAL_HEADER) {
            assert_eq!(
                UntrustedToken::<Local, V6>::try_from(invalid).unwrap_err(),
                expected_err
            );
        }
        if invalid.starts_with(V6::PUBLIC_HEADER) {
            assert_eq!(
                UntrustedToken::<Public, V6>::try_from(invalid).unwrap_err(),
                expected_err
            );
        }
    }

    #[test]
    fn empty_string() {
        assert_eq!(
            UntrustedToken::<Local, V2>::try_from("").unwrap_err(),
            Error::TokenFormat
        );
        assert_eq!(
            UntrustedToken::<Public, V2>::try_from("").unwrap_err(),
            Error::TokenFormat
        );
        assert_eq!(
            UntrustedToken::<Local, V3>::try_from("").unwrap_err(),
            Error::TokenFormat
        );
        assert_eq!(
            UntrustedToken::<Public, V3>::try_from("").unwrap_err(),
            Error::TokenFormat
        );
        assert_eq!(
            UntrustedToken::<Local, V4>::try_from("").unwrap_err(),
            Error::TokenFormat
        );
        assert_eq!(
            UntrustedToken::<Public, V4>::try_from("").unwrap_err(),
            Error::TokenFormat
        );
        assert_eq!(
            UntrustedToken::<Local, V5>::try_from("").unwrap_err(),
            Error::TokenFormat
        );
        assert_eq!(
            UntrustedToken::<Public, V5>::try_from("").unwrap_err(),
            Error::TokenFormat
        );
        assert_eq!(
            UntrustedToken::<Local, V6>::try_from("").unwrap_err(),
            Error::TokenFormat
        );
        assert_eq!(
            UntrustedToken::<Public, V6>::try_from("").unwrap_err(),
            Error::TokenFormat
        );
        assert_eq!(
            UntrustedToken::<Local, V2>::from_str("").unwrap_err(),
            Error::TokenFormat
        );
        assert_eq!(
            UntrustedToken::<Public, V2>::from_str("").unwrap_err(),
            Error::TokenFormat
        );
        assert_eq!(
            UntrustedToken::<Local, V3>::from_str("").unwrap_err(),
            Error::TokenFormat
        );
        assert_eq!(
            UntrustedToken::<Public, V3>::from_str("").unwrap_err(),
            Error::TokenFormat
        );
        assert_eq!(
            UntrustedToken::<Local, V4>::from_str("").unwrap_err(),
            Error::TokenFormat
        );
        assert_eq!(
            UntrustedToken::<Public, V4>::from_str("").unwrap_err(),
            Error::TokenFormat
        );
        assert_eq!(
            UntrustedToken::<Local, V5>::from_str("").unwrap_err(),
            Error::TokenFormat
        );
        assert_eq!(
            UntrustedToken::<Public, V5>::from_str("").unwrap_err(),
            Error::TokenFormat
        );
        assert_eq!(
            UntrustedToken::<Local, V6>::from_str("").unwrap_err(),
            Error::TokenFormat
        );
        assert_eq!(
            UntrustedToken::<Public, V6>::from_str("").unwrap_err(),
            Error::TokenFormat
        );
    }

    #[test]
    fn no_separators() {
        for token in TOKEN_LIST {
            let split = token.split('.').collect::<Vec<&str>>();
            let invalid: String = split.iter().copied().collect();

            test_untrusted_parse_fails(&invalid, Error::TokenFormat);
        }
    }

    #[test]
    // NOTE: See https://github.com/paseto-standard/paseto-spec/issues/17
    fn missing_payload() {
        for token in TOKEN_LIST {
            let split = token.split('.').collect::<Vec<&str>>();
            let invalid: String = format!("{}.{}..{}", split[0], split[1], split[3]);

            test_untrusted_parse_fails(&invalid, Error::TokenFormat);
        }
    }

    #[test]
    fn payload_too_short() {
        for token in TOKEN_LIST {
            let split = token.split('.').collect::<Vec<&str>>();
            let invalid: String = format!(
                "{}.{}.{}.{}",
                split[0],
                split[1],
                encode_b64(split[0].as_bytes()).unwrap(),
                split[3]
            );

            test_untrusted_parse_fails(&invalid, Error::TokenFormat);
        }
    }

    #[test]
    fn extra_after_footer() {
        for token in TOKEN_LIST {
            let mut invalid = token.to_string();
            invalid.push_str(".shouldNotBeHere");

            test_untrusted_parse_fails(&invalid, Error::TokenFormat);
        }
    }

    #[test]
    fn invalid_header() {
        // Invalid version
        assert_eq!(
            UntrustedToken::<Public, V2>::try_from(&V2_PUBLIC_TOKEN.replace("v2", "v4"))
                .unwrap_err(),
            Error::TokenFormat
        );
        assert_eq!(
            UntrustedToken::<Local, V2>::try_from(&V2_LOCAL_TOKEN.replace("v2", "v4")).unwrap_err(),
            Error::TokenFormat
        );
        assert_eq!(
            UntrustedToken::<Public, V3>::try_from(&V3_PUBLIC_TOKEN.replace("v3", "v2"))
                .unwrap_err(),
            Error::TokenFormat
        );
        assert_eq!(
            UntrustedToken::<Local, V4>::try_from(&V4_LOCAL_TOKEN.replace("v4", "v2")).unwrap_err(),
            Error::TokenFormat
        );
        assert_eq!(
            UntrustedToken::<Public, V4>::try_from(&V4_PUBLIC_TOKEN.replace("v4", "v2"))
                .unwrap_err(),
            Error::TokenFormat
        );
        assert_eq!(
            UntrustedToken::<Local, V5>::try_from(&V5_LOCAL_TOKEN.replace("v5", "v2")).unwrap_err(),
            Error::TokenFormat
        );
        assert_eq!(
            UntrustedToken::<Public, V5>::try_from(&V5_PUBLIC_TOKEN.replace("v5", "v2"))
                .unwrap_err(),
            Error::TokenFormat
        );
        assert_eq!(
            UntrustedToken::<Local, V6>::try_from(&V6_LOCAL_TOKEN.replace("v6", "v2")).unwrap_err(),
            Error::TokenFormat
        );
        assert_eq!(
            UntrustedToken::<Public, V6>::try_from(&V6_PUBLIC_TOKEN.replace("v6", "v2"))
                .unwrap_err(),
            Error::TokenFormat
        );

        // Invalid purpose
        assert_eq!(
            UntrustedToken::<Public, V2>::try_from(&V2_PUBLIC_TOKEN.replace("public", "local"))
                .unwrap_err(),
            Error::TokenFormat
        );
        assert_eq!(
            UntrustedToken::<Local, V2>::try_from(&V2_LOCAL_TOKEN.replace("local", "public"))
                .unwrap_err(),
            Error::TokenFormat
        );
        assert_eq!(
            UntrustedToken::<Public, V3>::try_from(&V3_PUBLIC_TOKEN.replace("public", "local"))
                .unwrap_err(),
            Error::TokenFormat
        );
        assert_eq!(
            UntrustedToken::<Local, V4>::try_from(&V4_LOCAL_TOKEN.replace("local", "public"))
                .unwrap_err(),
            Error::TokenFormat
        );
        assert_eq!(
            UntrustedToken::<Public, V4>::try_from(&V4_PUBLIC_TOKEN.replace("public", "local"))
                .unwrap_err(),
            Error::TokenFormat
        );
        assert_eq!(
            UntrustedToken::<Local, V5>::try_from(&V5_LOCAL_TOKEN.replace("local", "public"))
                .unwrap_err(),
            Error::TokenFormat
        );
        assert_eq!(
            UntrustedToken::<Public, V5>::try_from(&V5_PUBLIC_TOKEN.replace("public", "local"))
                .unwrap_err(),
            Error::TokenFormat
        );
        assert_eq!(
            UntrustedToken::<Local, V6>::try_from(&V6_LOCAL_TOKEN.replace("local", "public"))
                .unwrap_err(),
            Error::TokenFormat
        );
        assert_eq!(
            UntrustedToken::<Public, V6>::try_from(&V6_PUBLIC_TOKEN.replace("public", "local"))
                .unwrap_err(),
            Error::TokenFormat
        );
    }

    #[test]
    fn invalid_base64() {
        for token in TOKEN_LIST {
            let split = token.split('.').collect::<Vec<&str>>();

            let invalid: String = format!("{}.{}.{}!.{}", split[0], split[1], split[2], split[3]);
            test_untrusted_parse_fails(&invalid, Error::Base64);

            let invalid: String = format!("{}.{}.{}.{}!", split[0], split[1], split[2], split[3]);
            test_untrusted_parse_fails(&invalid, Error::Base64);
        }
    }

    #[cfg(feature = "v2")]
    #[test]
    fn valid_v2_local() {
        // "2-E-1"
        let valid_no_footer = "v2.local.97TTOvgwIxNGvV80XKiGZg_kD3tsXM_-qB4dZGHOeN1cTkgQ4PnW8888l802W8d9AvEGnoNBY3BnqHORy8a5cC8aKpbA0En8XELw2yDk2f1sVODyfnDbi6rEGMY3pSfCbLWMM2oHJxvlEl2XbQ";
        // "2-E-5"
        let valid_with_footer = "v2.local.5K4SCXNhItIhyNuVIZcwrdtaDKiyF81-eWHScuE0idiVqCo72bbjo07W05mqQkhLZdVbxEa5I_u5sgVk1QLkcWEcOSlLHwNpCkvmGGlbCdNExn6Qclw3qTKIIl5-zSLIrxZqOLwcFLYbVK1SrQ.eyJraWQiOiJ6VmhNaVBCUDlmUmYyc25FY1Q3Z0ZUaW9lQTlDT2NOeTlEZmdMMVc2MGhhTiJ9";
        assert!(UntrustedToken::<Local, V2>::from_str(valid_no_footer).is_ok());
        assert!(UntrustedToken::<Local, V2>::from_str(valid_with_footer).is_ok());

        let untrusted_no_footer = UntrustedToken::<Local, V2>::try_from(valid_no_footer).unwrap();
        let untrusted_with_footer =
            UntrustedToken::<Local, V2>::try_from(valid_with_footer).unwrap();

        // Note: We don't test for untrusted message, since it is encrypted.
        assert_eq!(untrusted_no_footer.untrusted_footer(), &[0u8; 0]);
        assert_eq!(
            untrusted_with_footer.untrusted_footer(),
            "{\"kid\":\"zVhMiPBP9fRf2snEcT7gFTioeA9COcNy9DfgL1W60haN\"}".as_bytes()
        );
    }

    #[cfg(feature = "v2")]
    #[test]
    fn valid_v2_public() {
        // "2-S-1"
        let valid_no_footer = "v2.public.eyJkYXRhIjoidGhpcyBpcyBhIHNpZ25lZCBtZXNzYWdlIiwiZXhwIjoiMjAxOS0wMS0wMVQwMDowMDowMCswMDowMCJ9HQr8URrGntTu7Dz9J2IF23d1M7-9lH9xiqdGyJNvzp4angPW5Esc7C5huy_M8I8_DjJK2ZXC2SUYuOFM-Q_5Cw";
        // "2-S-2"
        let valid_with_footer = "v2.public.eyJkYXRhIjoidGhpcyBpcyBhIHNpZ25lZCBtZXNzYWdlIiwiZXhwIjoiMjAxOS0wMS0wMVQwMDowMDowMCswMDowMCJ9flsZsx_gYCR0N_Ec2QxJFFpvQAs7h9HtKwbVK2n1MJ3Rz-hwe8KUqjnd8FAnIJZ601tp7lGkguU63oGbomhoBw.eyJraWQiOiJ6VmhNaVBCUDlmUmYyc25FY1Q3Z0ZUaW9lQTlDT2NOeTlEZmdMMVc2MGhhTiJ9";
        assert!(UntrustedToken::<Public, V2>::from_str(valid_no_footer).is_ok());
        assert!(UntrustedToken::<Public, V2>::from_str(valid_with_footer).is_ok());

        let untrusted_no_footer = UntrustedToken::<Public, V2>::try_from(valid_no_footer).unwrap();
        let untrusted_with_footer =
            UntrustedToken::<Public, V2>::try_from(valid_with_footer).unwrap();

        assert_eq!(
            untrusted_no_footer.untrusted_payload(),
            "{\"data\":\"this is a signed message\",\"exp\":\"2019-01-01T00:00:00+00:00\"}"
                .as_bytes()
        );
        assert_eq!(untrusted_no_footer.untrusted_footer(), &[0u8; 0]);

        assert_eq!(
            untrusted_with_footer.untrusted_payload(),
            "{\"data\":\"this is a signed message\",\"exp\":\"2019-01-01T00:00:00+00:00\"}"
                .as_bytes()
        );
        assert_eq!(
            untrusted_with_footer.untrusted_footer(),
            "{\"kid\":\"zVhMiPBP9fRf2snEcT7gFTioeA9COcNy9DfgL1W60haN\"}".as_bytes()
        );
    }

    #[cfg(feature = "v3")]
    #[test]
    fn valid_v3_public() {
        // "3-S-1"
        let valid_no_footer = "v3.public.eyJkYXRhIjoidGhpcyBpcyBhIHNpZ25lZCBtZXNzYWdlIiwiZXhwIjoiMjAyMi0wMS0wMVQwMDowMDowMCswMDowMCJ9qqEwwrKHKi5lJ7b9MBKc0G4MGZy0ptUiMv3lAUAaz-JY_zjoqBSIxMxhfAoeNYiSyvfUErj76KOPWm1OeNnBPkTSespeSXDGaDfxeIrl3bRrPEIy7tLwLAIsRzsXkfph";
        // "3-S-2"
        let valid_with_footer = "v3.public.eyJkYXRhIjoidGhpcyBpcyBhIHNpZ25lZCBtZXNzYWdlIiwiZXhwIjoiMjAyMi0wMS0wMVQwMDowMDowMCswMDowMCJ9ZWrbGZ6L0MDK72skosUaS0Dz7wJ_2bMcM6tOxFuCasO9GhwHrvvchqgXQNLQQyWzGC2wkr-VKII71AvkLpC8tJOrzJV1cap9NRwoFzbcXjzMZyxQ0wkshxZxx8ImmNWP.eyJraWQiOiJkWWtJU3lseFFlZWNFY0hFTGZ6Rjg4VVpyd2JMb2xOaUNkcHpVSEd3OVVxbiJ9";
        assert!(UntrustedToken::<Public, V3>::from_str(valid_no_footer).is_ok());
        assert!(UntrustedToken::<Public, V3>::from_str(valid_with_footer).is_ok());

        let untrusted_no_footer = UntrustedToken::<Public, V3>::try_from(valid_no_footer).unwrap();
        let untrusted_with_footer =
            UntrustedToken::<Public, V3>::try_from(valid_with_footer).unwrap();

        assert_eq!(
            untrusted_no_footer.untrusted_payload(),
            "{\"data\":\"this is a signed message\",\"exp\":\"2022-01-01T00:00:00+00:00\"}"
                .as_bytes()
        );
        assert_eq!(untrusted_no_footer.untrusted_footer(), &[0u8; 0]);

        assert_eq!(
            untrusted_with_footer.untrusted_payload(),
            "{\"data\":\"this is a signed message\",\"exp\":\"2022-01-01T00:00:00+00:00\"}"
                .as_bytes()
        );
        assert_eq!(
            untrusted_with_footer.untrusted_footer(),
            "{\"kid\":\"dYkISylxQeecEcHELfzF88UZrwbLolNiCdpzUHGw9Uqn\"}".as_bytes()
        );
    }

    #[cfg(feature = "v4")]
    #[test]
    fn valid_v4_public() {
        // "4-S-1"
        let valid_no_footer = "v4.public.eyJkYXRhIjoidGhpcyBpcyBhIHNpZ25lZCBtZXNzYWdlIiwiZXhwIjoiMjAyMi0wMS0wMVQwMDowMDowMCswMDowMCJ9bg_XBBzds8lTZShVlwwKSgeKpLT3yukTw6JUz3W4h_ExsQV-P0V54zemZDcAxFaSeef1QlXEFtkqxT1ciiQEDA";
        // "4-S-2"
        let valid_with_footer = "v4.public.eyJkYXRhIjoidGhpcyBpcyBhIHNpZ25lZCBtZXNzYWdlIiwiZXhwIjoiMjAyMi0wMS0wMVQwMDowMDowMCswMDowMCJ9v3Jt8mx_TdM2ceTGoqwrh4yDFn0XsHvvV_D0DtwQxVrJEBMl0F2caAdgnpKlt4p7xBnx1HcO-SPo8FPp214HDw.eyJraWQiOiJ6VmhNaVBCUDlmUmYyc25FY1Q3Z0ZUaW9lQTlDT2NOeTlEZmdMMVc2MGhhTiJ9";
        assert!(UntrustedToken::<Public, V4>::from_str(valid_no_footer).is_ok());
        assert!(UntrustedToken::<Public, V4>::from_str(valid_with_footer).is_ok());

        let untrusted_no_footer = UntrustedToken::<Public, V4>::try_from(valid_no_footer).unwrap();
        let untrusted_with_footer =
            UntrustedToken::<Public, V4>::try_from(valid_with_footer).unwrap();

        assert_eq!(
            untrusted_no_footer.untrusted_payload(),
            "{\"data\":\"this is a signed message\",\"exp\":\"2022-01-01T00:00:00+00:00\"}"
                .as_bytes()
        );
        assert_eq!(untrusted_no_footer.untrusted_footer(), &[0u8; 0]);

        assert_eq!(
            untrusted_with_footer.untrusted_payload(),
            "{\"data\":\"this is a signed message\",\"exp\":\"2022-01-01T00:00:00+00:00\"}"
                .as_bytes()
        );
        assert_eq!(
            untrusted_with_footer.untrusted_footer(),
            "{\"kid\":\"zVhMiPBP9fRf2snEcT7gFTioeA9COcNy9DfgL1W60haN\"}".as_bytes()
        );
    }

    #[cfg(feature = "v4")]
    #[test]
    fn valid_v4_local() {
        // "4-E-1"
        let valid_no_footer = "v4.local.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQAr68PS4AXe7If_ZgesdkUMvSwscFlAl1pk5HC0e8kApeaqMfGo_7OpBnwJOAbY9V7WU6abu74MmcUE8YWAiaArVI8XJ5hOb_4v9RmDkneN0S92dx0OW4pgy7omxgf3S8c3LlQg";
        // "4-E-5"
        let valid_with_footer = "v4.local.32VIErrEkmY4JVILovbmfPXKW9wT1OdQepjMTC_MOtjA4kiqw7_tcaOM5GNEcnTxl60WkwMsYXw6FSNb_UdJPXjpzm0KW9ojM5f4O2mRvE2IcweP-PRdoHjd5-RHCiExR1IK6t4x-RMNXtQNbz7FvFZ_G-lFpk5RG3EOrwDL6CgDqcerSQ.eyJraWQiOiJ6VmhNaVBCUDlmUmYyc25FY1Q3Z0ZUaW9lQTlDT2NOeTlEZmdMMVc2MGhhTiJ9";
        assert!(UntrustedToken::<Local, V4>::from_str(valid_no_footer).is_ok());
        assert!(UntrustedToken::<Local, V4>::from_str(valid_with_footer).is_ok());

        let untrusted_no_footer = UntrustedToken::<Local, V4>::try_from(valid_no_footer).unwrap();
        let untrusted_with_footer =
            UntrustedToken::<Local, V4>::try_from(valid_with_footer).unwrap();

        // Note: We don't test for untrusted message, since it is encrypted.
        assert_eq!(untrusted_no_footer.untrusted_footer(), &[0u8; 0]);
        assert_eq!(
            untrusted_with_footer.untrusted_footer(),
            "{\"kid\":\"zVhMiPBP9fRf2snEcT7gFTioeA9COcNy9DfgL1W60haN\"}".as_bytes()
        );
    }

    #[cfg(feature = "v5")]
    #[test]
    fn valid_v5_local() {
        // "5-E-2"
        let valid_no_footer = "v5.local.AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh-wjdU5zeIxLUPOs-uBsk9VkTHCgRQYBEzijVhv9SMaKwyLbBGNj7GQibM_DICmD4w7TX-cL3t4LQluqKfC-HfJwfnPHOZTkh7sKiRSIEOgrfRojUb6CM3RF6QbuKsBlCR1jczg1QeCHEk186hKCbvXG5NtQdA";
        // "5-E-3"
        let valid_with_footer = V5_LOCAL_TOKEN;
        assert!(UntrustedToken::<Local, V5>::from_str(valid_no_footer).is_ok());
        assert!(UntrustedToken::<Local, V5>::from_str(valid_with_footer).is_ok());

        let untrusted_no_footer = UntrustedToken::<Local, V5>::try_from(valid_no_footer).unwrap();
        let untrusted_with_footer =
            UntrustedToken::<Local, V5>::try_from(valid_with_footer).unwrap();

        // Note: We don't test for untrusted message, since it is encrypted.
        assert_eq!(untrusted_no_footer.untrusted_footer(), &[0u8; 0]);
        assert_eq!(
            untrusted_with_footer.untrusted_footer(),
            "{\"kid\":\"test-key\"}".as_bytes()
        );
    }

    #[cfg(feature = "v5")]
    #[test]
    fn valid_v5_public() {
        // "5-S-2"
        let valid_no_footer = "v5.public.eyJkYXRhIjoidGhpcyBpcyBhIHNlY3JldCBtZXNzYWdlIiwiZXhwIjoiMjAzMC0wMS0wMVQwMDowMDowMCswMDowMCJ9y9NfsiHpBlaiehulh8CaaIoPXP_PJTsw0AqFthWOuJoVP0kHfsiwsYKjN_QuNKP5yHnDsYxrviedPORViXzk5uAyWX1FOwyiOQcx00EcdySyjQWuLFwgP0NzgvSfU1ssORBTeqe3HBKwXy0E1A7fjbi3WbSJuJ65_TvC7drhKpZVsiD__SBtP2JJFsFp1jZNlDAwQonUefIfpBilPozFxfNEX0VQk5bTfWm_-GJ1knMWMAhlABp0XZ18-lYOWGmqo2UfLQSrPXHsodmnBgfpc7kY1eIGYfGExPK70BotKZhsdenqWucnFe4MVOKNU1zKFCY94xz0q8-wDmhZ7u2PZAWJWjGA3vJFZ77TSdgQHcL9g_AJ8YcVftHOwl4lzABF1u_4zDEarum9lhigROARbmj2yxS6j4gzufOCcmnTmwRGwyIenrrKWsqQfRf7eYpPpyMFYRq2NYYmRJvHZpqhK9TLooarnoPGHJwMA7qS4vpvxStBzhqkJspMmPN6RSB7ObnXC_qWibA1sfUlOnNfWRBOnc-atrMgwu-4efiNQ_AR2inFdiFaEormaQvCmZ1yk3w2mSM_T9JMBZB-8BtmwmFjOPfm9kEEWPgZYCvEaMrgkSnTsqq8aDyZC44eTypsVFQ0cFevsCAbTLoj2UOlcI04wDL_5VQ_W-aLPbibo080Dbs-Q8S7IBhxsc3J1Fj3lPqSOopSVl3xdnsOR0holdJ0ACmDCXbY1IIVTHGaR7T1NF5LColXI6QKQKx91m2ZDdae8c369WhCK69Q0ylVV6V-TaDgXWZofsIqVt6KgNgDCzbVYpyS06TXudasggNwcpPtx7Bqr6xd6TCbd5mVQO4lE-vy3iJYtzPYIKdOacWSmJ4LdTAWnUx4xXheCMWFyqH2wQOoMQajaDoGykc_l2hZ8eMLPpp1WC4ijpome82NZAeyW49VxjumqZj1nVArQt_SHrX60U98FKu_gJ4sSpeKaTqa6RFwIx2sxaXfc-PwjgAvl83VGahn76urCwxZv3U-Lm8za07Wutj5HXDBPDCxlXY_PEm7BiR8HzusTYj2rGQdrmfz-NhoJwgaC1CQpaRJ-CqiPpzo9iYc4Kux1fm8Z7HZh4A1T_1-bPZsCQrA3tBg06lvBXRu8S-rY0jMZpTwwXConxJmJ27U1MkZRRZnMkCB2e7mCjtzW1TbeJe9q5cSrmqiRKKRq8zkbCyNwYQ6BS8fU0bxb558a9aAqBdZDLWdCoWUHoDZUCHhUFCb4WleqvqNpvlVheXlW81q9XXoLiXw2mJ6qjgMEKh8Uk5y2BIYCt9xDdk9ODS-4rws4bP9UNvaXtR6bIWoo75-9tfi9rVTjLgBDtfzLTeANukpUaqKPbKp1EyDdL0CtoA04fSYoilPhp3l5XGvJZxLpntv_D7mQCBm7Nc8ZeC7rhOLg71-MzZa2bEQZV49JQ6m6me7M4qVt9EAQxEqqnmaeqjrapVuNASq_kGjUQh6nL8X37J39BAEuRzRTYRbdrOz0fiLu9x9x7B5LaAPmpFssGeeWC2Mst24sS072J8U2HsTZGuVjsi8JURVnbyWb5MWe2QYmXL1dqy3bSrn92xCA-iiteK1kiFkNusGsWMR-8O6VZOqCzpXbWGFJGCumonWDAUsJTALV9UWMd_HETfsUfKvFiByrHqiR1FtC-0Yv7cHYwFLEL5SvOWdnRXuiMQSkWfybk9q8Mum2UGL9pN1U1rKxRppAoySUjD8McNFw6T-Wuct2szUuHwGu46WnsWdrFjaM3XRKiW-vt45kkjDYne6Qkk1dkutedHfFMV-21guOiy7trpg3wcwwM1l87wdJlZGv9-m2eaDCepMiBN4SX9acP_rupwvUJgl2BuJBJm12XqbMds7HlJMM7S6Fd8KJxmx3623QDqqL_Z5UBuzK4bXkBIZmicMOxusjyfHTlQLEyc1VuY8GB-bDrEVATWuwpZKAFA6RjRcWqo5eIDBV4mMzPPXdq0pEMlnPwEnW3n0A1EzbtMyMeFF9zj5qq7PlFGibW0U-BA0fnfgLaQy-FeJSE3LcnFXmZpgpZ4IPiULWz2J5FLyMfaWt9J22b3BWXr_BL9-Yc371iizc_VDnSsRZwJkbJ7FxvSXLJ4hJxxa45W4jwC-UEHDvSKt8WUxKZttMlJuz8yaxilTHwDvV8A9u1uq9lmqAFgEEqn0HGHmhDoJSYI2481rrbzjkxoObOvwqBJzCdkLgtqL5qo7MoNmPxcwFmrAiMhV86bgYUK_jyP-fTni9mUmJqd9oo1CXyHPeJLvwa60OQ1-kkWU7-ddrjVKxiPBlpVwdamhUL2KgwG1e-cHyJJhMigxFmwW-UZPERS5j6ZtpkgSKmMreYQWNmwHL4NbGC5rjew-eCREXnBCDc0SjZ6y2YHYSzaAjS8gvAaTP0-rSpHx8aeZn2Pxp2t7bf9r4mf2xh_MGXvsfvzaiu3B6UmX--ZMDJr8XoKLVgv21cuU0KtaO6In63FsB5wGiwN1rYWpiSQ_SveMxT_goyQaARQjPWAANQi0CWn1h3lNTKEonabvFPaMVxTeGe4-nAvqk2G9N5qU2cayOCqQSK36q4Nbqr4QwyZFJCOfNx8m8jEW847Qhp9eGYPAZO1ieDfVKHANrOHD0TiTD_hTRG0JoqnGZl-3BfEEFwx6P4MEQQFbpxYhA8pO8e_-wrFYgXC_EEqDsK6ROLWEC8gsP0VjXG5hrlMefAfyQ73cINf3PghgoKqccCoD3u7DQsxKVKvp9D1Nl72cC5rwj3AKbC3DdGqWmxHj1b_bcBKk-qREH9lKqXZRFbL9G3ouukKS7VjC0LQjf4oATRJo8WFaNSPGALiMqfNdncCN5nXCk0FR3qjr6YTxQ8M0BufQmphWIdMD1ydWf2KUY00ROtuqW7fZ0FoMEiyBGXSujMX4_HbO2cJe1Dida65SVM3ENuiE4aFvEQhoY50qvfliF75T4m834Rj5A1ANIamevj4IX8vBxfyWsIu43U5JJKnur2vSNDCV2G4Hh8OCeoOLkiOPzkRPLgnpU8Oz5uu43Jq4tsS9Usq8Ydr7X3ubJzOLBV8O_fzGxrk4zyyUWJWO3mdycyUgnITcLsSqsUVVupxX0bIYdlYYgeml0fQYZHoOQKDi_wcmrsbmEbooVjCIYlSHFcF19Mwdt8WMv69i_aBeTZxNgGy5n9keENDMRJC0Tm5r5RcUip-FJwAIdhSGg58_U7L0XxiTeisyR8J6yjdhSnnFBbFb6ZGemJrUHkzybYYD6HX1Hh-yHF5Jcgywc19lBubqaF59KGZeDfj755VfL7avjWC7-WyWnw-gbP7ZoTsBf0IurAc2bdB4ReiQshDO01orQDDc-OLo8I5pmFBzWBORtuZT1fiQbt-EL2tEBWuJ3u612MhJt20VbV8R9Klmt2lDFa_D2MDyolbfHr4OnDN1HxyNj5yzdHhgLbbJmzQAnup05UfX-SXMx6gWCCsckpVJBTPubdgfx6SF1HJknfWhMsRno4DRKqy9V04Mh09oB3MgBdW8RieIZKPcPAgF_1RSblqGERWs2sokM_n-Td1w7TcOJbwv6CbuMi93o_iWmbeWTj4repovaS4yNSzLW73_Bgx0HVHB4Tob_XHx_rOQ9FJjXC3ym0LWrnsq-5mHM28Nr9pcq8dIbrFqM4vuA9pCvPbWD4-3oa8L40KfsDk0lo66r7zYr0GMOH_cHUgOL63FY1qUzbSU9_FnkrjtuAquqfgJeuNGsaM-yBh72-ZNfh7sImzpI6y9-g_8Wi9B0yHaBKvUErp0gJoFOWoBLJzMxvfWrFdzjLGdsa7dEagt3mdzfceRoyUHA3lFfsLCZV5hzotio0A0eSkeJBBilBVX6xXP0bOynu-RxfegeQnVz-K02DPV0cWaZE18gstpZoeeKOQfOE6-3-AtUhM4KaA6gPN_VAWbu6EeZnrHFuaNERJfWywrjIfC6yWIRTJtRVE1vA8SlI-jxdlqGVn4Yj06nn4PAH0j-_gMzQTAme2RBEii4bMmZrpnZdWrQaSu9dS5FmC3MRT1n_DROKSqz4K5TXk4KXYRkmIc76PjGtgNM_FeQ-itV7rG-n9SAb5H0ZF8t8upsgOrLQUmwAgeJyhX5ksJWFvZ6ezvbGOOr_9RW8oPqj5JIhlznhHMOGd7iV8CK_cfusdBNc19Sa_gVMMLHB45qEWzevbjgttrC5zKbZG0Dtikq1F2Xhqtbq__hk6szuiXenXFDnxBQh5lPtkWqSbPyn9xq0-oJalJnlV0r-VH0cwLrJxsQi-rTA0cHY41F7ej5WW2kdSERYv16dvRqFRWvaQTXHORymaIAi-4lReqgEP4QagdXa7GED-12Yg9RI8TC9nLG8eqcJDdXXvJmUsY_zBzioB_2H3spp2HE32s4ma7gHnae0TqrJCkYyxHQg1VdBVhZ0ENzca_RdLlzMCeB5XxQ7DqRxkMgrvMDn7b1vminnAKYtPJiXV1F5jEwlruynSGz5P4J82e55JbzafKDtm4KB67CaFtBuQf7sOKS9iP6GtCHMpot7BwHZUa2x8Ih8KHjYmnocNxUi0Oag_vSbBI9YHv6rLDbWD-H4w4jQPgaBLRriIR4_fEB9TyPtIFiA0-8c61A5CgJ3hYc4ZlFN4myKEVD0u0qMUNyJPndO638DxzTrkhIFCsg9mKXuPx_Pqf8Riicli8V_LOKwSOkUqGB3aGO_oknZdlPviTGnKUdE7rWcV3kg17Rm-xfpcrOoeP2fwd8jY5o_pwOWC_MavCAMHFPNdRBGtOf6gCZ57wr3Z__3iv5G7ci03GTP7JfzAxo0WlNjya8jiEG7j1ep70VkJnmqzW2wlGFngvhmClhrkF_Xnhf5Q3k4aNfZL2PjmDr8UfEIiNEBDjv5-I62Bop5zFk6Uyxluiek_GVvDEuTylrx4E3GttTfb9ZeX6u5IGobLAXFHvrC7eENYuS4V4KDoWWH_NPmbQzymhP7HMt-tRwZzSaP-pviLCNIA0dyqLA9-OFGvXsBHdoSfgzXbznW6yY_9IvsZE2-pYH9ldgBXvse0-1DGGYgBdmJK_YCXkWUE68D755sjpYk5EZ4u0ptdwXNORl2h7Jp4gh0nVZPhMDwex8WvNo6lGpm6eZ2LTM8b_o9g4zM313N2yCGPCEGziedlKtyZX_UgMxmWk-noYwE_Fjh5PmxIVa-QeiLjdRddBapObiC-3ReNdfjazlw5y3OQEa8zE3mwM-7GAju224x11jeriCr76hkrVWFO-QWhJuRK4k8xQXftJ_AZfBOpy_1EZulrf5izUOUubdVbnBMeB29g4eeLPQVR3mztIO0Ay9BrPz6X-eL31svLBtRB2gHoAYoPSEO4cQDF7EQKEA8Bhh-9bbPCp1zTpb-chKsQzwSwPX9wbmnRGF2CS8mshZt1Fn77tvS_LSV5h0HhjS2QdNVMLD49h-rAHciPlhjp4zlU-zpLC0EHcHZwg4l0nlPf2jfMrfpgvOIu1OnobiQWF4c1hqzankQ-a00tJpNhCRfxkiu0HvaGGc-d17-C5X17PRgdHusfMbbaeTqEnzUsWFi4oWy1niIzkU2GRjsSTMi9hmBf75XgIy28Lsvt63rR-Icxg6Wi_4MydWWvmJjOFABWrk7BoTFCiOJ30NWtVP8AoT0dI6dIqN29z2Ay4Q7J50lPiBcIoTd5qr6hbEXYzDTpIuATB-EhvuN5TkfA9M4vfba6Z8F_7fJp8D-smUR5fpoxNY7RJYClIVHGRbpS2hwJAaqX_rWsDZr1nfSlnM9Raut6vEZP0GkwkriQydLZkTqztx3c7Gq3MLcJrHuvPuAcp5J7L9CvQwnQMzMoCIW_z0kFQeTKSgJjVczOsNE8nIk8L1lfeY-xtJWs31Ha5jkQGJR2h_NU_Cmqu3qhPzia2ZLjiZvNkXzj2giT7RTgq_cvcR0RZHamX06tIGvNfXPIVev3ZkMQei7A0Jx_nzZGRiixFrLjE1bcwXQrPsEoaCa7oqHgJVDmt64paMvGt45aMREMPp1m16bfSVLfxVzuUOY0sqOnMD0vTsw0oLVim3_j9D1x1rLEjNFlaaXCIk9Pa6FNqcHGW1uMZMY7c4ENtfr_eSVyRnbXA0-r2HSNMa3ziAAAAAAAAAAAAAAAAAAAAAAAAAAAHDBceIygxNw";
        // "5-S-3"
        let valid_with_footer = V5_PUBLIC_TOKEN;
        assert!(UntrustedToken::<Public, V5>::from_str(valid_no_footer).is_ok());
        assert!(UntrustedToken::<Public, V5>::from_str(valid_with_footer).is_ok());

        let untrusted_no_footer = UntrustedToken::<Public, V5>::try_from(valid_no_footer).unwrap();
        let untrusted_with_footer =
            UntrustedToken::<Public, V5>::try_from(valid_with_footer).unwrap();

        assert_eq!(
            untrusted_no_footer.untrusted_payload(),
            "{\"data\":\"this is a secret message\",\"exp\":\"2030-01-01T00:00:00+00:00\"}"
                .as_bytes()
        );
        assert_eq!(untrusted_no_footer.untrusted_footer(), &[0u8; 0]);

        assert_eq!(
            untrusted_with_footer.untrusted_payload(),
            "{\"data\":\"this is a secret message\"}".as_bytes()
        );
        assert_eq!(
            untrusted_with_footer.untrusted_footer(),
            "{\"kid\":\"test-key\"}".as_bytes()
        );
    }

    #[cfg(feature = "v6")]
    #[test]
    fn valid_v6_local() {
        // "6-E-2"
        let valid_no_footer = "v6.local.AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh_SGDTXZedISBSPYmj5y6y2-w71UR-96tD6RzBfiy1KVaF_KLNV7Zr9TRpRprMBrEIcEIwoZvTafEjSES9nfrwGpNA_XX99_7hMU1kejN8lH-iMrnHCouXxl6vtMBJh7X4i08fdvg";
        // "6-E-3"
        let valid_with_footer = V6_LOCAL_TOKEN;
        assert!(UntrustedToken::<Local, V6>::from_str(valid_no_footer).is_ok());
        assert!(UntrustedToken::<Local, V6>::from_str(valid_with_footer).is_ok());

        let untrusted_no_footer = UntrustedToken::<Local, V6>::try_from(valid_no_footer).unwrap();
        let untrusted_with_footer =
            UntrustedToken::<Local, V6>::try_from(valid_with_footer).unwrap();

        // Note: We don't test for untrusted message, since it is encrypted.
        assert_eq!(untrusted_no_footer.untrusted_footer(), &[0u8; 0]);
        assert_eq!(
            untrusted_with_footer.untrusted_footer(),
            "{\"kid\":\"test-key\"}".as_bytes()
        );
    }

    #[cfg(feature = "v6")]
    #[test]
    fn valid_v6_public() {
        // "6-S-2"
        let valid_no_footer = "v6.public.eyJkYXRhIjoidGhpcyBpcyBhIHNlY3JldCBtZXNzYWdlIiwiZXhwIjoiMjAzMC0wMS0wMVQwMDowMDowMCswMDowMCJ9TiP3dbYoTvSHbZ4Y_EvSturs0OFoOxodGYsfQIteab1TNgJVpWQlqZADnq0JRmfZzYdioGpiJAWxuoJgRM-BrWL5hN6UlLdrJc7wCvLzyTfY2cpJJYxbBTGoDWebbYE-UjxMa-UrPv0SmFruNuKdYu-f9L3EwJHijET_YbD4-h6Z2UzbIwRVfRAxlvujAvxLRfM397cP-QoFSk0LGV70Vw7wNbqLlVu1_e8xLPoZhAV0DLmU0A3qD3oJaoVxFOCYSo7GnK9LsKpOtaa8vV9WA34kAA7bWO1eumUILF19dlSFDCl3GHpbYmGRMz1SZ40umo03Hf5jHrf2oRTs93i4gPW7qoZnHiIaIAcIFX-djHDOJ0XyRjDjtCnYXUEKFbv0qxT7R3t8rllXrMPVbOKAYiay0Crd-PmARgpdt4YRogKGC6mUZFBD7lMQxtZdODhHmBTR97zacAH59fj9x6RI2hJMF-ZmLKOvKp0OpzfpqbHM5dAme2nq-szmTylx75VnpfO8tn31WRrYiHt1yfUGrVsoF-wxAgbhdsVpq8vwmo1IFEuA0BtNzNvCoXsGaNPXYmOJ6KfASrJ2S3FHFoY8NGPe1aM00Atbg9nLdgJZNRx_o_n_Hoi8gHPX23bBt3x0yweF1q6vu0lD0Mr_toUOICcp2deNV-6guuw5ZL3Y8rN-B6XoZgocdOU-BmJB_P47hiWoxc9e75_yXKef4jzN07hpkx2jMkTzkzLng4LgZmYYbJLLP0YF7OUraEswNGz7-bI5C_X3KuiXBibCE_zPecuoqtt0b_goVP3sGKFtIhEUJrNP2Tm0bFeVPLMPMZjvykgrS-_O3UEOM32ysPwz28NdN1Wf2A1ncRfsH5ZJVog-MY7IAMOZ7A7PBGatuK-NpnEOzgx5fSQmflfSI9uzrgfZnS6zxMEe8n1FMpdkdQZQz4HZ7mUlvhX8uu15Mj3NqIhueufGBDlywLLHd806ZE-cxPm_xLz_iUtVCVw5fJHI6qnKWeaKOpHJYPRYFoFU_iRbNCAomyoqJ66yr2q6oQg3Aq2mCMaKtQme0zJZtZH97AP39NvTtFjP6xREEzxBAmoN-LQJuq2OhsoswBD9HvzKI125-KwPk-wPxvTIiA8v_NRbfy3rLtxzZLyjXueGWGBE6MZjLWIZruZOJ7Ra53CB-Sf9rCftscgY-LP-9ynpAXnnEtIJtpsGCstiyd5LG5XXwUG-2QW2rDHXdFMYkkDco2QbHa_8T-xvy4nDTZ8WSFqCH0GEbZSNN2YNcr6V2aSbx110iHjpVcOI6yvibbkHiEPxEpQwEnUbvLUwUOJTKlob3ElopNjMHEJXsmBk-KGtlMw054-EIgBu7pClDVmlwYLm-6UZyBWkGbG58virTGGJqFS5hN33qbCiFuab13g-f-d-UjJCYiZ_UtOLzeumMtnbrrbcd-M4pcGeg6dJsZ16sYwrD3A0hdT-jWqP7qIR5hnBOeKYBlsof1usUPTCIRsAY7tS864WN9BB3rkZKbv2bWb1U47GbnfMCprFRWIlH4q9nOjZUD8dwlWdInuuEfappwzAVCk7xqgO9BedQxrO-ZPVAZmQ4CXXEyEQDJ8tqnun-dQhcHXemldhOb9g2uE2Df9qNkCTIElbqSrSR4m9TONvrT-2hzT_nmi-RRDbgWQ9DOpxKE_xpHtrqrO7A3ZO9qEoibFA647QekNiC59wiYecDtqWtTTFZRU-CCSdflrfb7DsXJi3V1olmY0REmCto1vEvsVW8Hrr4f58R8SYXOAhbNLAaH5aRnsP04w9tk3Ufv9unnoOUFzDQqsLhm5qqhInu4jim3tGUWK6l2_Berb4BSlOhfkxIGKCqIhtooGOcT8deq5ufayB-UZxjQZsLlKPHxxBUvMsKlI_euoKUhSvIaVdtt6_dgbyJg5O8ECnOsizNY6860YEJoZgkN-jYSDBNTAgzkGtHioRHVUq_KLbPxag9OKzuRmH8WhUsIHa2tcIBKUC55FUClC_5S3GA6sTKoKOV9cfKm-qZUg3r2bq9UFRauFDcPYlQOkYRkoBjo28M3_OVi2LyOO2VapSbi9Q7afa6OI9_BNtl__s2h49dsTgrEjSixqMV65lui2IlyMWNwgyCco9soJiV2NMK5DdJX1bm-jjvhdCElxWFUrGFzy4D02skAPy8PISsd08mCLDRiAcCArV4uI13E9uCGMxEp1FGDTjgh2_3JIt6Bwbw5jPNRe_Oe-wXee0ld2SKPGyUmeCpKhLNS8ebarI5yuDGFXpjV9M_kiy_kQDQwZTfJ_M1XLQRGNYlCPeXAP5p_OYHq0nv2LQUk5Cameh3FRY0O9xtqqKwciHYBTcqLbFDCdSmTzsr2Rq7ryxCdROBtY0wJuoj6MPlmRCDQ1M3_zCle_wyEIOOcdSxeluPwdTOyUEYb17i6NwnMaKoabYneXkwz1lHHSxZwg6O3wXO3tGhIc9Qh-dJ-VthOph13MYMrlj6hEVzmrgOPawB2mhsLm_Ed9Olq0nlTZ01eZHiDVc1uOxB5psH59utKjrR_EotsNUzbXVxiFfcoYSBHF6EEAdNmRMQYwEF3MhrZnZ95Wey4AQpKJ0KJI6KVWSqlBfmPLdneO2pfdoafj-VomLzcjbhB4LLaAVcP6P5BildNLDdaKDUXkE_fhtCD_X3EhglIQ6CeXo7m3ApMWhU2aCQZoRbig09bN-BsejT3O7pyX3fgxH1ZgKXgHD7T1nqD2jZrAcmlQjkEHXFvH2b6E6mW8LxnEWxZ-5VW_0iAeJEzbZF-oFaYlbAMfTynF9Httwyiz9A5cKmDasdS-ySK2fswlGMsnTUiaVZC8oGzyrZiEz6fMGghgxhXM_iIMSa5wxho-kDmlrZNpvyMKI2JNCYykDgMl0rPO4bWcbGx7dFkWJybUDotC3gqT8JqQd-FBXGkhdwQTGsdZdgOVEu2vrhTLz2cgHx3NnDmI4hhoUbvxGJir-b9amxkP_e9bQ7k0GxnwFSvxBTehhdpGEpgKdvgbls1aRURnCoOhFThJQFtGh_0jWzp1Mu5Tas5CTQXukvVP2guEQmH5ORWpdqCgKg4SJs9EsvMtNWAAVe2pl9TtvRjCEn_0OAT0JDhMmMjVvhJ6hpbC3u7zb5vP8_QcPWIWLkKSnscXg5ufu8wosQEFHWWRwdHyEiZCsw8fs7gd0hJm50NLU2-AAAAAAAAAAAAAAAAAAAAAAABQjNT8";
        // "6-S-3"
        let valid_with_footer = V6_PUBLIC_TOKEN;
        assert!(UntrustedToken::<Public, V6>::from_str(valid_no_footer).is_ok());
        assert!(UntrustedToken::<Public, V6>::from_str(valid_with_footer).is_ok());

        let untrusted_no_footer = UntrustedToken::<Public, V6>::try_from(valid_no_footer).unwrap();
        let untrusted_with_footer =
            UntrustedToken::<Public, V6>::try_from(valid_with_footer).unwrap();

        assert_eq!(
            untrusted_no_footer.untrusted_payload(),
            "{\"data\":\"this is a secret message\",\"exp\":\"2030-01-01T00:00:00+00:00\"}"
                .as_bytes()
        );
        assert_eq!(untrusted_no_footer.untrusted_footer(), &[0u8; 0]);

        assert_eq!(
            untrusted_with_footer.untrusted_payload(),
            "{\"data\":\"this is a secret message\"}".as_bytes()
        );
        assert_eq!(
            untrusted_with_footer.untrusted_footer(),
            "{\"kid\":\"test-key\"}".as_bytes()
        );
    }

    #[test]
    fn local_token_nonce_tag_no_payload_v4() {
        assert!(UntrustedToken::<Local, V4>::try_from(
            "v4.local.444444bbbbb444444444bbb444444bbb44444444444444888888888888888cJJbbb44444444",
        )
        .is_err());
    }

    #[test]
    fn local_token_nonce_tag_no_payload_v3() {
        assert!(UntrustedToken::<Public, V3>::try_from(
            "v3.local.oooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooo",
        ).is_err());
    }

    #[test]
    fn local_token_nonce_tag_no_payload_v5() {
        assert!(UntrustedToken::<Local, V5>::try_from(
            "v5.local.AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0-P0BBQkNERUZHSElKS0xNTk8",
        )
        .is_err());
    }

    #[test]
    fn public_token_signature_no_payload_v5() {
        assert!(
            UntrustedToken::<Public, V5>::try_from(&format!(
                "v5.public.{}",
                encode_b64(vec![0u8; V5::PUBLIC_SIG]).unwrap()
            ))
            .is_err()
        );
    }

    #[test]
    fn local_token_nonce_tag_no_payload_v6() {
        assert!(UntrustedToken::<Local, V6>::try_from(
            "v6.local.AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0-Pw",
        )
        .is_err());
    }

    #[test]
    fn public_token_signature_no_payload_v6() {
        assert!(
            UntrustedToken::<Public, V6>::try_from(&format!(
                "v6.public.{}",
                encode_b64(vec![0u8; V6::PUBLIC_SIG]).unwrap()
            ))
            .is_err()
        );
    }

    #[test]
    fn non_canonical_base64() {
        // Trailing bits of the last Base64url character must be zero. A 98-byte payload leaves
        // two bits for that: 'B' (000001) sets one, so the token is rejected.
        let valid = format!("v6.local.{}", encode_b64(vec![7u8; 98]).unwrap());
        assert!(UntrustedToken::<Local, V6>::try_from(valid.as_str()).is_ok());
        let invalid = format!("{}B", &valid[..valid.len() - 1]);
        assert_eq!(
            UntrustedToken::<Local, V6>::try_from(invalid.as_str()).unwrap_err(),
            Error::Base64
        );
    }

    #[test]
    fn test_get_footer_from_trusted() {
        let mut footer = Footer::default();
        footer.add_additional("t", "v").unwrap();
        let mut tt = TrustedToken::_new(
            "v3.local.",
            b"test msg",
            footer.to_string().unwrap().as_bytes(),
            b"",
        )
        .unwrap();
        assert!(Footer::try_from(&tt).is_ok());
        tt.footer = Vec::<u8>::new();
        assert!(Footer::try_from(&tt).is_err());
    }

    #[test]
    #[cfg(feature = "v6")]
    fn test_trusted_claims() {
        let mut footer = Footer::default();
        footer.add_additional("t", "v").unwrap();
        let mut tt = TrustedToken::_new(
            "v3.local.",
            b"test msg",
            footer.to_string().unwrap().as_bytes(),
            b"",
        )
        .unwrap();
        let claims = Claims::new().unwrap();
        tt.set_payload_claims(claims.clone());

        assert_eq!(tt.payload_claims.unwrap(), claims);
    }
}

#[cfg(all(test, feature = "serde", feature = "v6"))]
mod test_trusted {
    use super::*;
    use crate::claims::ClaimsValidationRules;
    use crate::keys::{Generate, SymmetricKey};
    use crate::local;
    use crate::version::private::Version;
    use crate::version6::V6;

    #[test]
    /// Simple serialize -> deserialize test to ensure that round trip produces the same result
    fn test_serde() {
        let sk = SymmetricKey::<V6>::generate().unwrap();
        let mut claims = Claims::new().unwrap();
        // additional claim for searching in the JSON output
        claims.add_additional("test", "serde").unwrap();
        let mut footer = Footer::default();
        footer.add_additional("test", "footer").unwrap();
        let token = local::encrypt(&sk, &claims, Some(&footer), None).unwrap();
        let validation_rules = ClaimsValidationRules::default();
        let untrusted = UntrustedToken::<Local, V6>::try_from(&token).unwrap();

        assert_eq!(
            &untrusted,
            &serde_json::from_str::<UntrustedToken<Local, V6>>(
                &serde_json::to_string(&untrusted).unwrap()
            )
            .unwrap()
        );

        let trusted =
            local::decrypt(&sk, &untrusted, &validation_rules, Some(&footer), None).unwrap();

        let json = serde_json::to_string(&trusted).unwrap();
        // a couple of manual assertions that some keys values have appeared in the JSON
        assert!(json.contains("\"payload\""));
        assert!(json.contains("\"payload_claims\""));
        assert!(json.contains("\\\"test\\\":\\\"serde\\\""));
        // footer is a Vec<u8> so need a fixed byte slice to compare in JSON
        assert!(json.contains(
            "\"footer\":[123,34,116,101,115,116,34,58,34,102,111,111,116,101,114,34,125]"
        ));
        // implicit_assert = None so shouldn't appear in the serialized version
        assert!(!json.contains("implicit_assert"));

        let output: TrustedToken = serde_json::from_str(&json).unwrap();

        assert_eq!(output, trusted);
        assert_eq!(output.payload_claims.unwrap(), claims);
    }

    #[test]
    fn deserialize_rejects_short_message() {
        // Must error out instead of panicking later in `decrypt()`/`verify()`.
        let json = r#"{"message":[1,2,3],"footer":[]}"#;
        assert!(serde_json::from_str::<UntrustedToken<Local, V6>>(json).is_err());
        assert!(serde_json::from_str::<UntrustedToken<Public, V6>>(json).is_err());

        // Exactly nonce + tag / signature length: still no ciphertext / message.
        let json = format!(r#"{{"message":{:?},"footer":[]}}"#, vec![0u8; 64]);
        assert!(serde_json::from_str::<UntrustedToken<Local, V6>>(&json).is_err());
        let json = format!(
            r#"{{"message":{:?},"footer":[]}}"#,
            vec![0u8; V6::PUBLIC_SIG]
        );
        assert!(serde_json::from_str::<UntrustedToken<Public, V6>>(&json).is_err());
    }

    #[test]
    fn deserialize_accepts_valid_and_roundtrips() {
        let json = format!(r#"{{"message":{:?},"footer":[102]}}"#, vec![0u8; 65]);
        let t = serde_json::from_str::<UntrustedToken<Local, V6>>(&json).unwrap();
        assert_eq!(t.untrusted_payload().len(), 1);
        assert_eq!(t.untrusted_footer(), b"f");
        let again: UntrustedToken<Local, V6> =
            serde_json::from_str(&serde_json::to_string(&t).unwrap()).unwrap();
        assert_eq!(t, again);
    }
}
