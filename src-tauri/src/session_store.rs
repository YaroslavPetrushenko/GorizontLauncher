//! The launcher session lives in the operating system's credential vault.
//!
//! The game-server token is never returned to the web view, written to a config file, put on a command line
//! or logged. If the vault cannot be written, sign-in fails instead of falling back to plaintext storage.
//! Pending revocations are kept in the same protected entry until the server accepts them.

use keyring::{Entry, Error as KeyringError};
use serde::{Deserialize, Serialize};
use std::sync::Mutex;

const SERVICE: &str = "ru.gorizont.launcher";
const ENTRY: &str = "game-session-v1";
const SCHEMA_VERSION: u32 = 1;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredSession {
    pub nickname: String,
    pub token: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct VaultData {
    #[serde(default)]
    schema_version: u32,
    #[serde(default)]
    active: Option<StoredSession>,
    #[serde(default)]
    pending_revocations: Vec<StoredSession>,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct SessionInfo {
    pub username: String,
}

impl VaultData {
    fn decode(text: &str) -> Result<Self, String> {
        let data: VaultData = serde_json::from_str(text)
            .map_err(|e| format!("Повреждена запись сессии в системном хранилище: {e}"))?;
        if data.schema_version != SCHEMA_VERSION {
            return Err("Неизвестная версия записи сессии в системном хранилище".into());
        }
        Ok(data)
    }

    fn encode(&self) -> Result<String, String> {
        serde_json::to_string(self).map_err(|e| format!("Не удалось закодировать сессию: {e}"))
    }
}

/// Only the operating-system credential store is used in the application. There is no file/localStorage
/// fallback: a failure is reported to the user and no session is saved.
pub struct SessionVault {
    entry: Option<Entry>,
    unavailable: Option<String>,
    data: Mutex<VaultData>,
}

impl SessionVault {
    pub fn open() -> Self {
        let entry = match Entry::new(SERVICE, ENTRY) {
            Ok(entry) => entry,
            Err(e) => return Self {
                entry: None,
                unavailable: Some(format!("Системное хранилище секретов недоступно: {e}")),
                data: Mutex::new(VaultData { schema_version: SCHEMA_VERSION, active: None, pending_revocations: Vec::new() }),
            },
        };
        let empty = || VaultData { schema_version: SCHEMA_VERSION, active: None, pending_revocations: Vec::new() };
        let data = match entry.get_password() {
            Ok(text) => match VaultData::decode(&text) {
                Ok(data) => data,
                Err(error) => return Self { entry: Some(entry), unavailable: Some(error), data: Mutex::new(empty()) },
            },
            Err(KeyringError::NoEntry) => VaultData { schema_version: SCHEMA_VERSION, active: None, pending_revocations: Vec::new() },
            Err(e) => return Self {
                entry: Some(entry),
                unavailable: Some(format!("Не удалось прочитать сессию из системного хранилища: {e}")),
                data: Mutex::new(VaultData { schema_version: SCHEMA_VERSION, active: None, pending_revocations: Vec::new() }),
            },
        };
        Self { entry: Some(entry), unavailable: None, data: Mutex::new(data) }
    }

    /// A vault error is reported to the caller. There is deliberately no plaintext file/localStorage fallback.
    pub fn available(&self) -> Result<(), String> {
        match &self.unavailable {
            Some(error) => Err(error.clone()),
            None => Ok(()),
        }
    }

    fn save(entry: &Entry, data: &VaultData) -> Result<(), String> {
        let text = data.encode()?;
        if data.active.is_none() && data.pending_revocations.is_empty() {
            match entry.delete_credential() {
                Ok(()) | Err(KeyringError::NoEntry) => Ok(()),
                Err(e) => Err(format!("Не удалось удалить сессию из системного хранилища: {e}")),
            }
        } else {
            entry.set_password(&text)
                .map_err(|e| format!("Не удалось сохранить сессию в системном хранилище: {e}"))
        }
    }

    /// Apply a change only when the OS vault accepted it. The in-memory copy is never ahead of the vault.
    fn mutate<T>(&self, change: impl FnOnce(&mut VaultData) -> (T, bool)) -> Result<T, String> {
        let entry = self.entry.as_ref().ok_or_else(|| self.unavailable.clone().unwrap_or_else(|| "Системное хранилище недоступно".into()))?;
        let mut guard = self.data.lock().unwrap_or_else(|e| e.into_inner());
        let mut next = guard.clone();
        let (value, changed) = change(&mut next);
        if changed {
            Self::save(entry, &next)?;
            *guard = next;
        }
        Ok(value)
    }

    pub fn info(&self) -> Option<SessionInfo> {
        let guard = self.data.lock().unwrap_or_else(|e| e.into_inner());
        guard.active.as_ref().map(|session| SessionInfo { username: session.nickname.clone() })
    }

    pub fn current(&self) -> Option<StoredSession> {
        self.data.lock().unwrap_or_else(|e| e.into_inner()).active.clone()
    }

    pub fn pending(&self) -> Vec<StoredSession> {
        self.data.lock().unwrap_or_else(|e| e.into_inner()).pending_revocations.clone()
    }

    /// Store a token only after the server has issued it. An older active token is queued for revocation.
    pub fn replace_active(&self, nickname: &str, token: &str) -> Result<(), String> {
        if nickname.trim().is_empty() || token.is_empty() {
            return Err("Сервер не выдал токен сессии".into());
        }
        self.mutate(|data| {
            if let Some(old) = data.active.replace(StoredSession { nickname: nickname.to_string(), token: token.to_string() }) {
                if !data.pending_revocations.contains(&old) {
                    data.pending_revocations.push(old);
                }
            }
            ((), true)
        })
    }

    /// Remove the active session locally and keep its token in the protected pending-revocation list.
    pub fn retire_active(&self) -> Result<bool, String> {
        self.mutate(|data| {
            let Some(old) = data.active.take() else { return (false, false); };
            if !data.pending_revocations.contains(&old) {
                data.pending_revocations.push(old);
            }
            (true, true)
        })
    }

    pub fn clear_active(&self) -> Result<(), String> {
        self.mutate(|data| {
            let changed = data.active.take().is_some();
            ((), changed)
        })
    }

    pub fn forget_pending(&self, session: &StoredSession) -> Result<(), String> {
        self.mutate(|data| {
            let before = data.pending_revocations.len();
            data.pending_revocations.retain(|s| s != session);
            ((), data.pending_revocations.len() != before)
        })
    }
}

/// Read the vault in a test without touching the real OS credential store.
#[cfg(test)]
pub fn decode_vault_for_test(text: &str) -> Result<(Option<StoredSession>, Vec<StoredSession>), String> {
    let data = VaultData::decode(text)?;
    Ok((data.active, data.pending_revocations))
}

#[cfg(test)]
pub fn encode_vault_for_test(active: Option<StoredSession>, pending: Vec<StoredSession>) -> String {
    VaultData { schema_version: SCHEMA_VERSION, active, pending_revocations: pending }.encode().unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_round_trip_keeps_active_and_pending_separate() {
        let active = StoredSession { nickname: "PlayerOne".into(), token: "active-token".into() };
        let pending = StoredSession { nickname: "OldPlayer".into(), token: "old-token".into() };
        let text = encode_vault_for_test(Some(active.clone()), vec![pending.clone()]);
        let (decoded_active, decoded_pending) = decode_vault_for_test(&text).unwrap();
        assert_eq!(decoded_active, Some(active));
        assert_eq!(decoded_pending, vec![pending]);
    }

    #[test]
    fn a_damaged_vault_is_an_error_not_a_plaintext_fallback() {
        assert!(decode_vault_for_test("not json").is_err());
        assert!(decode_vault_for_test("{\"schemaVersion\":99}").is_err());
    }

    /// Manual check of the real OS vault. Uses a separate throwaway entry and removes it afterwards.
    #[test]
    #[ignore]
    fn os_credential_vault_round_trip() {
        let entry = Entry::new(SERVICE, &format!("selftest-{}", std::process::id())).unwrap();
        let payload = encode_vault_for_test(Some(StoredSession { nickname: "VaultTest".into(), token: "not-a-real-token".into() }), vec![]);
        entry.set_password(&payload).unwrap();
        assert_eq!(entry.get_password().unwrap(), payload);
        entry.delete_credential().unwrap();
        assert!(matches!(entry.get_password(), Err(KeyringError::NoEntry)));
    }
}
