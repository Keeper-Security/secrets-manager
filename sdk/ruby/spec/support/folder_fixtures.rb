# frozen_string_literal: true

require 'json'
require 'base64'

# Builds a get_folders response the way the vault does, so specs can feed real ciphertext through
# the folder read path. A root folder key is wrapped with the app key (AES-GCM) and its data is
# AES-CBC. A subfolder key is wrapped with the shared folder (root) key: 64 bytes for AES-CBC,
# 60 bytes for AES-GCM. Subfolder data uses the same cipher as its key wrap.
module FolderFixtures
  # folders: array of { uid:, parent: (nil for a root), name:, cipher: :cbc or :gcm (subfolders only),
  #                     data: (optional hash that replaces the default { 'name' => name }),
  #                     omit_data: true leaves the data field out of the response }
  # Returns { json: <response body>, keys: { uid => raw folder key } }.
  def build_folders_response(app_key:, folders:)
    crypto = KeeperSecretsManager::Crypto
    keys = {}
    encrypted = []

    folders.each do |f|
      folder_key = crypto.generate_encryption_key_bytes
      keys[f[:uid]] = folder_key
      data_json = JSON.generate(f[:data] || { 'name' => f[:name] })

      if f[:parent].nil?
        wrapped = crypto.encrypt_aes_gcm(folder_key, app_key)
        data = crypto.encrypt_aes_cbc(data_json, folder_key)
      else
        root_key = keys.fetch(shared_folder_uid(folders, f))
        if f.fetch(:cipher) == :gcm
          wrapped = crypto.encrypt_aes_gcm(folder_key, root_key)
          data = crypto.encrypt_aes_gcm(data_json, folder_key)
        else
          wrapped = crypto.encrypt_aes_cbc(folder_key, root_key)
          data = crypto.encrypt_aes_cbc(data_json, folder_key)
        end
      end

      entry = { 'folderUid' => f[:uid], 'folderKey' => Base64.strict_encode64(wrapped), 'records' => [] }
      entry['data'] = Base64.strict_encode64(data) unless f[:omit_data]
      entry['parent'] = f[:parent] if f[:parent]
      encrypted << entry
    end

    { json: JSON.generate({ 'folders' => encrypted, 'records' => [] }), keys: keys }
  end

  private

  def shared_folder_uid(folders, folder)
    current = folder
    current = folders.find { |x| x[:uid] == current[:parent] } while current[:parent]
    current[:uid]
  end
end

RSpec.configure { |c| c.include FolderFixtures }
