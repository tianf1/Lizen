//! Domain-specific enums with stable string mappings for database columns.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::DomainError;

macro_rules! str_enum {
    ($(#[$meta:meta])* $name:ident { $($variant:ident => $text:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case")]
        pub enum $name {
            $($variant),+
        }

        impl $name {
            /// Every variant of this enum, in declaration order.
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            /// Returns the stable `snake_case` string persisted in database columns.
            #[must_use]
            pub const fn as_str(&self) -> &'static str {
                match self {
                    $(Self::$variant => $text),+
                }
            }

            /// Parses the stable database string back into the enum.
            #[must_use]
            pub fn from_db_str(value: &str) -> Option<Self> {
                match value {
                    $($text => Some(Self::$variant),)+
                    _ => None,
                }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl FromStr for $name {
            type Err = DomainError;

            fn from_str(value: &str) -> Result<Self, Self::Err> {
                Self::from_db_str(value).ok_or_else(|| {
                    DomainError::InvalidInput(format!(
                        "unknown {} value: {value}",
                        stringify!($name)
                    ))
                })
            }
        }
    };
}

str_enum!(
    /// Subscription / deployment plan tier of a workspace.
    PlanTier {
        SelfHosted => "self_hosted",
        Free => "free",
        Pro => "pro",
        Enterprise => "enterprise",
    }
);

str_enum!(
    /// Role of an administrator inside a workspace (or platform).
    AdminRole {
        PlatformAdmin => "platform_admin",
        Owner => "owner",
        Developer => "developer",
        Agent => "agent",
    }
);

str_enum!(
    /// Generic lifecycle status shared by workspaces, admin users, and applications.
    RecordStatus {
        Active => "active",
        Paused => "paused",
        Suspended => "suspended",
    }
);

str_enum!(
    /// Policy applied when an entitlement exceeds `max_concurrent` sessions.
    ConcurrencyPolicy {
        RejectNew => "reject_new",
        EvictOldest => "evict_oldest",
    }
);

str_enum!(
    /// Whether a subject is an anonymous single-key holder or a registered account.
    SubjectType {
        AnonymousKey => "anonymous_key",
        RegisteredUser => "registered_user",
    }
);

str_enum!(
    /// Lifecycle status of a subject.
    SubjectStatus {
        Active => "active",
        Frozen => "frozen",
        Banned => "banned",
    }
);

str_enum!(
    /// Lifecycle status of an entitlement.
    EntitlementStatus {
        Active => "active",
        Frozen => "frozen",
        Expired => "expired",
        Revoked => "revoked",
    }
);

str_enum!(
    /// Lifecycle status of a license key.
    LicenseKeyStatus {
        Unused => "unused",
        Redeemed => "redeemed",
        Frozen => "frozen",
        Revoked => "revoked",
    }
);

str_enum!(
    /// Lifecycle status of a device binding.
    DeviceStatus {
        Active => "active",
        Unbound => "unbound",
        Blacklisted => "blacklisted",
    }
);

str_enum!(
    /// Lifecycle state of an active session.
    SessionState {
        Online => "online",
        Kicked => "kicked",
        Expired => "expired",
    }
);

str_enum!(
    /// Kind of value targeted by a blacklist entry.
    BlacklistTargetType {
        Ip => "ip",
        Cidr => "cidr",
        HwidFactor => "hwid_factor",
        Subject => "subject",
    }
);

str_enum!(
    /// Actor that produced an audit log entry.
    AuditActorType {
        Admin => "admin",
        Agent => "agent",
        Client => "client",
        System => "system",
    }
);

#[cfg(test)]
mod tests {
    use super::{
        AdminRole, AuditActorType, BlacklistTargetType, ConcurrencyPolicy, DeviceStatus,
        EntitlementStatus, LicenseKeyStatus, PlanTier, RecordStatus, SessionState, SubjectStatus,
        SubjectType,
    };

    #[test]
    fn round_trips_every_enum_through_its_stable_string() {
        macro_rules! check {
            ($ty:ty) => {
                for value in <$ty>::ALL {
                    let text = value.as_str();
                    assert_eq!(<$ty>::from_db_str(text), Some(*value));
                    assert_eq!(text.parse::<$ty>().ok(), Some(*value));
                    let json = serde_json::to_string(value).expect("serialize");
                    assert_eq!(json, format!("\"{text}\""));
                }
            };
        }
        check!(PlanTier);
        check!(AdminRole);
        check!(RecordStatus);
        check!(ConcurrencyPolicy);
        check!(SubjectType);
        check!(SubjectStatus);
        check!(EntitlementStatus);
        check!(LicenseKeyStatus);
        check!(DeviceStatus);
        check!(SessionState);
        check!(BlacklistTargetType);
        check!(AuditActorType);
    }
}
