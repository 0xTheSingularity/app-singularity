use ledger_device_sdk::nvm::*;

/// Size the SDK's settings screen expects for the storage.
pub const SETTINGS_SIZE: usize = 10;

/// Index of the switch allowing transactions the app cannot show in full. Off by default.
pub const SETTING_BLIND_SIGNING: usize = 0;

ledger_device_sdk::nvm_data! {
    static mut DATA: AtomicStorage<[u8; SETTINGS_SIZE]> = AtomicStorage::new(&[0u8; SETTINGS_SIZE]);
}

/// Settings stored in flash, changed only from the settings screen.
#[derive(Clone, Copy, Default)]
pub struct Settings;

impl Settings {
    /// The settings storage, for `nvm_settings`.
    ///
    /// # Safety
    /// No other reference to the storage may be in use while the returned one is: call it once,
    /// for the home screen, and read settings only through [`Self::get_element`] in between.
    #[inline(never)]
    pub unsafe fn get_mut(&mut self) -> &'static mut AtomicStorage<[u8; SETTINGS_SIZE]> {
        let data = &raw mut DATA;
        // SAFETY: the pointer to the static is valid and aligned, and the caller guarantees that
        // no other reference to the storage is in use while the returned one is.
        unsafe { (*data).get_mut() }
    }

    pub fn get_element(&self, index: usize) -> u8 {
        let data = &raw const DATA;
        // SAFETY: the app is single-threaded and the settings screen, which holds the only
        // mutable reference, is not running while a command is handled.
        let storage = unsafe { (*data).get_ref() };
        storage.get_ref()[index]
    }

    pub fn blind_signing_enabled(&self) -> bool {
        self.get_element(SETTING_BLIND_SIGNING) != 0
    }
}
