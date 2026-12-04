# frozen_string_literal: true

require 'spec_helper'

# A get_secret folder entry with data is an NSF (Keeper Drive) folder. Only the entry tells the two kinds
# apart, so the mark comes from the raw response and does not depend on the SDK decrypting the name.
RSpec.describe KeeperSecretsManager::Core::SecretsManager do
  let(:app_key) { KeeperSecretsManager::Crypto.generate_encryption_key_bytes }

  let(:config) do
    KeeperSecretsManager::Storage::InMemoryStorage.new(
      'hostname' => 'mock.keepersecurity.com',
      'clientId' => 'mock-client-id',
      'privateKey' => Base64.strict_encode64(SecureRandom.random_bytes(32)),
      'appKey' => Base64.strict_encode64(app_key),
      'serverPublicKeyId' => '10'
    )
  end

  def manager_for(body)
    described_class.new(config: config, custom_post_function: nsf_http_response(body),
                        logger: Logger.new(StringIO.new))
  end

  let(:direct_record_uid) { 'directRecord_______AA' }

  it 'marks the folders and records of an NSF entry and leaves a legacy folder and a direct share unmarked' do
    nsf = nsf_folder_entry('nsfFolder___________AA', app_key: app_key, name: 'Drive', record_uid: 'nsfRecord__________AA')
    legacy = nsf_folder_entry('legacyFolder________AA', app_key: app_key, record_uid: 'legacyRecord_______AA')
    direct = nsf_encrypted_record(direct_record_uid, 'Direct', app_key)

    response = manager_for('folders' => [nsf, legacy], 'records' => [direct]).get_secrets(full_response: true)

    folders = response.folders.to_h { |f| [f.uid, f] }
    expect(folders['nsfFolder___________AA'].is_drive).to be(true)
    expect(folders['legacyFolder________AA'].is_drive).to be(false)

    records = response.records.to_h { |r| [r.uid, r] }
    expect(records['nsfRecord__________AA'].is_drive).to be(true)
    expect(folders['nsfFolder___________AA'].records.map(&:is_drive)).to eq([true])
    expect(records['legacyRecord_______AA'].is_drive).to be(false)
    expect(records[direct_record_uid].is_drive).to be(false)
  end

  it 'marks an NSF entry whose name does not decrypt' do
    nsf = nsf_folder_entry('nsfFolder___________AA', app_key: app_key, name: 'Drive',
                           data_key: SecureRandom.random_bytes(32), record_uid: 'nsfRecord__________AA')

    response = manager_for('folders' => [nsf]).get_secrets(full_response: true)

    expect(response.folders.map(&:is_drive)).to eq([true])
    expect(response.records.map(&:is_drive)).to eq([true])
  end
end
