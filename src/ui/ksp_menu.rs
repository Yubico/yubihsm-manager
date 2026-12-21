/*
 * Copyright 2025 Yubico AB
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

use openssl::base64;
use yubihsmrs::object::{ObjectAlgorithm, ObjectCapability, ObjectDescriptor, ObjectHandle, ObjectType};
use yubihsmrs::Session;
use crate::traits::ui_traits::YubihsmUi;
use crate::ui::helper_operations::{display_menu_headers, display_wrapkey_shares};
use crate::common::error::MgmError;
use crate::common::types::SelectionItem;
use crate::hsm_operations::ksp::{AuthCredential, KspOperations};
use crate::hsm_operations::asym::AsymmetricOperations;
use crate::hsm_operations::wrap::{WrapKeyType, WrapOperations, WrapOpSpec, WrapType};
use crate::ui::helper_io::{write_bytes_to_file, get_path, get_pem_from_file};

static KSP_HEADER: &str = "KSP Setup";

pub struct Ksp<T: YubihsmUi + Clone> {
    ui: T,
}

impl<T: YubihsmUi + Clone> Ksp<T> {

    pub fn new(interface: T) -> Self {
        Ksp { ui: interface  }
    }

    pub fn guided_setup(&self, session: &Session, authkey: &ObjectDescriptor) -> Result<(), MgmError> {

        let intro_text = "Follow this guided setup to prepare the YubiHSM to be used with Windows KSP/CNG provider.\n\
    You will be prompted to enter values for the wrap key and authentication keys.\n\
    Please ensure you have the necessary permissions and that you record the wrap key shares securely.";

        display_menu_headers(&self.ui, &[crate::MAIN_HEADER, KSP_HEADER], intro_text)?;


        self.ui.display_info_message("Beginning the setup process.");

        KspOperations::check_privileges(authkey)?;
        self.ui.display_info_message("User has sufficient privileges to perform KSP setup.");

        let rsa_decrypt = self.ui.get_confirmation("Add RSA decryption capabilities?")?;

        self.ui.display_info_message("Importing KSP wrap key...");
        let wrapkey_type = self.ui.select_one_item(
            &[SelectionItem { value: WrapKeyType::Aes, label: "AES256 wrap key".to_string(), description: "Uses the device's pseudorandom number generator to generate an AES256 key that is then imported into the device as a Wrap Key".to_string() },
                SelectionItem { value: WrapKeyType::RsaPublic, label: "RSA public wrap key".to_string(), description: "Import an RSA public key from a PEM file".to_string() }],
            Some(&WrapKeyType::Aes),
            Some("Select the type of wrap key to import:"))?;

        let id = self.ui.get_new_object_id(0)?;
        let domains = self.ui.select_object_domains(&authkey.domains())?;
        let wrapkey_id = if wrapkey_type == WrapKeyType::RsaPublic {
            if !authkey.capabilities().contains(&ObjectCapability::PutPublicWrapKey) {
                return Err(MgmError::Error("Current user does not have the necessary permissions to import a public wrap key".to_string()));
            }
            let filepath = self.ui.get_public_rsa_filepath("Enter path to PEM file containing the RSA public key:")?;
            let pem = get_pem_from_file(&filepath)?;
            if pem.len() > 1 {
                self.ui.display_warning("Multiple PEM objects found in file. Only the first one is read");
            }
            let wrapkey_id = KspOperations::import_ksp_public_wrapkey(session, id, &domains, rsa_decrypt, pem[0].to_owned())?;
            self.ui.display_success_message(format!("Successfully imported public wrap key with ID  0x{:04x}", wrapkey_id).as_str());
            wrapkey_id
        } else {
            let shares = self.ui.get_sss_n_shares("Enter the number of shares to create:")?;
            let threshold = self.ui.get_sss_m_threshold("Enter the number of shares necessary to re-create the key:", shares)?;
            let (wrapkey_id, wrapkey_shares) = KspOperations::import_ksp_wrapkey(
                session, id, &domains, rsa_decrypt, shares, threshold)?;
            self.ui.display_success_message(format!("Successfully imported wrap key with ID  0x{:04x}", wrapkey_id).as_str());

            display_wrapkey_shares(&self.ui, wrapkey_shares.shares_data)?;
            self.ui.display_info_message("All key shares have been recorded and cannot be displayed again\n");
            wrapkey_id
        };

        self.ui.display_info_message("Importing application authentication key...");
        let appkey_desc = KspOperations::import_app_authkey(
            session,
            self.ui.get_new_object_id(0)?,
            &domains,
            rsa_decrypt,
            self.get_auth_credential("application authentication key")?,
        )?;
        self.ui.display_success_message(format!("Successfully imported application authentication key with ID  0x{:04x}", appkey_desc.object_id()).as_str());

        let auditkey = if self.ui.get_confirmation("Create an audit key? ")? {
            self.ui.display_info_message("Importing audit key...");
            let key_desc = KspOperations::import_audit_authkey(
                session,
                self.ui.get_new_object_id(0)?,
                &domains,
                self.get_auth_credential("audit key")?,
            )?;
            self.ui.display_success_message(format!("Successfully imported audit key with ID  0x{:04x}", key_desc.object_id()).as_str());
            Some(key_desc)
        } else {
            None
        };

        if self.ui.get_confirmation("Export keys? ")? {
            self.export_keys(session, wrapkey_id, wrapkey_type, appkey_desc, auditkey)?;
        }

        self.ui.display_success_message("KSP setup completed successfully!");

        if self.ui.get_confirmation("Delete the current authentication key (strongly recommended)?")? {
            session.delete_object(authkey.object_id(), ObjectType::AuthenticationKey)?;
        }

        Ok(())
    }

    /// Asks for the kind of authentication key, then reads a password or a path to a PEM file
    /// containing an EC P256 public key accordingly.
    fn get_auth_credential(&self, key_name: &str) -> Result<AuthCredential, MgmError> {
        let auth_type = self.ui.select_one_item(
            &[SelectionItem { value: false, label: "Password".to_string(), description: "Session authenticated using a password-derived key".to_string() },
              SelectionItem { value: true, label: "EC P256".to_string(), description: "Session authenticated using EC key with curve secp256r1".to_string() }],
            Some(&false),
            Some(format!("Select authentication type for the {}:", key_name).as_str()))?;

        if !auth_type {
            return Ok(AuthCredential::Password(
                self.ui.get_password(format!("Enter {} password:", key_name).as_str(), true)?));
        }

        let filepath = self.ui.get_public_ecp256_filepath("Enter path to ECP256 public key PEM file:")?;
        let pems = get_pem_from_file(&filepath)?;
        if pems.len() > 1 {
            self.ui.display_warning("Multiple PEM objects found in file. Only the first one is read");
        }
        let (_, _, key) = AsymmetricOperations::parse_asym_pem(pems[0].to_owned())?;
        self.ui.display_info_message("Detected PEM file with EC P256 public key. Creating asymmetric authentication key...");
        Ok(AuthCredential::PublicKey(key))
    }

    fn export_keys(&self, session: &Session, wrapkey_id: u16, wrapkey_type: WrapKeyType, appkey: ObjectDescriptor, auditkey: Option<ObjectDescriptor>) -> Result<(), MgmError> {
        let dir = get_path(&self.ui, "Enter export destination directory:", true, "")?;

        let mut export_objects = vec![appkey];
        if let Some(key) = auditkey {
            export_objects.push(key);
        }
        let export_objects = export_objects.iter().map(|obj| ObjectHandle { object_id: obj.object_id(), object_type: *obj.object_type() }).collect();

        let wrap_op_spec = WrapOpSpec {
            wrapkey_id,
            wrapkey_type,
            wrap_type: WrapType::Object,
            include_ed_seed: false,
            aes_algorithm: Some(ObjectAlgorithm::Aes256),
            oaep_algorithm: Some(ObjectAlgorithm::RsaOaepSha256),
            mgf1_algorithm: Some(ObjectAlgorithm::Mgf1Sha256),
        };

        let wrapped_keys = WrapOperations::export_wrapped(session, &wrap_op_spec, &export_objects)?;
        for key in wrapped_keys {
            let filename = format!("{}/0x{:04x}-{}.yhw", dir, key.object_id, key.object_type);
            if let Some(err) = &key.error {
                self.ui.display_warning(format!("Failed to wrap {} with ID 0x{:04x}: {}. Skipping...", key.object_type, key.object_id, err).as_str());
                continue;
            }
            write_bytes_to_file(&self.ui, base64::encode_block(&key.wrapped_data).as_bytes(), filename.as_str())?;
        }

        self.ui.display_info_message(format!("\nAll keys have been exported to {}", dir).as_str());

        Ok(())
    }
}