//! What a failure of the other server, or of the way to it, means for the
//! contract.

use std::io;

use kmipkit_plugin::kmipkit::protocol::Enumerated;
use kmipkit_plugin::kmipkit::spec::ResultReason;
use kmipkit_plugin::kmipkit::{Error, transport};
use kmipkit_plugin::{BackendError, ErrorKind};

pub(crate) fn error(kind: ErrorKind, detail: impl Into<String>) -> BackendError {
    BackendError::new(kind, detail)
}

pub(crate) fn bad(detail: impl Into<String>) -> BackendError {
    error(ErrorKind::BadParameters, detail)
}

pub(crate) fn unsupported(detail: impl Into<String>) -> BackendError {
    error(ErrorKind::UnsupportedParameters, detail)
}

/// What a request that failed means for the call it was part of.
///
/// - `changed`: an earlier request of the same call changed something in the
///   other server. Then nobody can promise that nothing changed.
/// - `changes`: this request asks for a change.
/// - `field`: what *Invalid Field* means in this call: the reason says that
///   a value of the request is wrong, and not which.
pub(crate) fn failure(
    failed: &Error,
    changed: bool,
    changes: bool,
    field: ErrorKind,
) -> BackendError {
    let kind = match failed {
        _ if changed => ErrorKind::OutcomeUnknown,
        // The other server read the request and refused it: it did nothing.
        Error::Server { reason, .. } => refusal(reason.and_then(Enumerated::known), field),
        // `nothing_was_sent` is true only of what failed before a byte of
        // the request left: settings, the name of the host, a connection
        // refused, the TLS handshake. Of a connection that was open and was
        // lost, or went silent, it is false.
        _ if failed.nothing_was_sent() => ErrorKind::Unavailable,
        // The request may have arrived, and its answer did not, or cannot
        // be read.
        _ if changes => ErrorKind::OutcomeUnknown,
        // A request that only reads changed nothing, arrived or not.
        Error::Transport(_) => ErrorKind::Unavailable,
        _ => ErrorKind::Internal,
    };
    error(kind, failed.to_string())
}

/// The kind of a *Result Reason* (KMIP 2.1, section 11.45).
fn refusal(reason: Option<ResultReason>, field: ErrorKind) -> ErrorKind {
    use ErrorKind as K;
    use ResultReason as R;
    match reason {
        Some(
            R::PermissionDenied
            | R::NotAuthorised
            | R::AuthenticationNotSuccessful
            | R::IncompatibleCryptographicUsageMask
            | R::ConstraintViolation
            | R::UsageLimitExceeded,
        ) => K::Denied,
        Some(R::InvalidField | R::InvalidAttribute | R::InvalidAttributeValue) => field,
        Some(R::WrongKeyLifecycleState) => K::WrongState,
        Some(R::ItemNotFound | R::ObjectNotFound | R::ObjectDestroyed) => K::KeyNotFound,
        Some(R::NonUniqueNameAttribute | R::ObjectAlreadyExists) => K::AlreadyExists,
        Some(R::OperationNotSupported) => K::NotSupported,
        Some(
            R::UnsupportedCryptographicParameters
            | R::FeatureNotSupported
            | R::KeyFormatTypeNotSupported
            | R::UnknownEnumeration,
        ) => K::UnsupportedParameters,
        Some(
            R::BadCryptographicParameters
            | R::MissingInitializationVector
            | R::InvalidCorrelationValue,
        ) => K::BadParameters,
        Some(R::CryptographicFailure) => K::CryptoFailure,
        Some(R::NotExtractable | R::Sensitive) => K::NotExtractable,
        Some(R::ServerLimitExceeded) => K::NoSpace,
        _ => K::Internal,
    }
}

/// What a failure means while the backend is opened: something else must be
/// written in the settings, or it is a matter of time.
pub(crate) fn opening(failed: &Error) -> BackendError {
    let kind = match failed {
        // With TLS 1.3 a client learns that its certificate was not taken
        // when it reads the first answer. It is an alert, and not the
        // system, that ended the connection: the kind is `Other`.
        Error::Transport(transport::Error::Io(lost)) if lost.kind() != io::ErrorKind::Other => {
            ErrorKind::Unavailable
        }
        // A certificate one of the two does not take, a file that cannot be
        // read, a client the other server does not know, or no KMIP 2.
        _ => ErrorKind::BadSettings,
    };
    // The alert is lost if the connection is closed before it is read, and
    // then nobody can tell the two apart.
    let hint = match kind == ErrorKind::Unavailable && !failed.nothing_was_sent() {
        true => ". A server that does not take the certificate of this one may end so too",
        false => "",
    };
    error(kind, format!("the other server: {failed}{hint}"))
}

#[cfg(test)]
mod tests {
    use kmipkit_plugin::kmipkit::spec::ResultStatus;

    use super::*;

    fn refused(reason: ResultReason) -> Error {
        Error::Server {
            status: ResultStatus::OperationFailed.into(),
            reason: Some(reason.into()),
            message: None,
            sent: None,
        }
    }

    fn lost(kind: io::ErrorKind) -> Error {
        Error::Transport(transport::Error::Io(kind.into()))
    }

    #[test]
    fn a_refusal_of_the_other_server_is_the_kind_of_its_reason() {
        use ErrorKind as K;
        use ResultReason as R;
        for (reason, kind) in [
            (R::PermissionDenied, K::Denied),
            (R::WrongKeyLifecycleState, K::WrongState),
            (R::ItemNotFound, K::KeyNotFound),
            (R::ObjectDestroyed, K::KeyNotFound),
            (R::NonUniqueNameAttribute, K::AlreadyExists),
            (R::BadCryptographicParameters, K::BadParameters),
            (R::CryptographicFailure, K::CryptoFailure),
            (R::GeneralFailure, K::Internal),
            (R::InvalidField, K::UnsupportedParameters),
        ] {
            let said = failure(&refused(reason), false, true, K::UnsupportedParameters);
            assert_eq!(said.kind, kind, "{reason:?}");
        }
    }

    #[test]
    fn only_a_change_that_may_have_arrived_is_an_outcome_nobody_knows() {
        use ErrorKind as K;
        let kind =
            |failed: &Error, changed, changes| failure(failed, changed, changes, K::Internal).kind;
        let nobody = lost(io::ErrorKind::ConnectionRefused);
        let handshake = Error::Transport(transport::Error::Handshake("no".to_owned()));
        let cut = lost(io::ErrorKind::UnexpectedEof);
        let late = lost(io::ErrorKind::TimedOut);
        for never_left in [&nobody, &handshake] {
            assert_eq!(kind(never_left, false, true), K::Unavailable);
        }
        for on_its_way in [&cut, &late] {
            assert_eq!(kind(on_its_way, false, true), K::OutcomeUnknown);
            assert_eq!(kind(on_its_way, false, false), K::Unavailable);
        }
        // An answer that arrived and nobody understands.
        let noise = Error::UnexpectedResponse("noise".to_owned());
        assert_eq!(kind(&noise, false, true), K::OutcomeUnknown);
        assert_eq!(kind(&noise, false, false), K::Internal);
        // After a change, no later failure promises that nothing changed.
        for later in [&nobody, &cut, &refused(ResultReason::PermissionDenied)] {
            assert_eq!(kind(later, true, false), K::OutcomeUnknown);
        }
    }

    #[test]
    fn what_time_does_not_mend_is_of_the_settings() {
        let nobody = lost(io::ErrorKind::ConnectionRefused);
        assert_eq!(opening(&nobody).kind, ErrorKind::Unavailable);
        let handshake = Error::Transport(transport::Error::Handshake("expired".to_owned()));
        assert_eq!(opening(&handshake).kind, ErrorKind::BadSettings);
        let unknown = refused(ResultReason::PermissionDenied);
        assert_eq!(opening(&unknown).kind, ErrorKind::BadSettings);
    }
}
