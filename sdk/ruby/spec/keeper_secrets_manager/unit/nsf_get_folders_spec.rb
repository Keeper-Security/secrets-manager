# frozen_string_literal: true

require 'spec_helper'

# The get_folders endpoint never lists an NSF (Keeper Drive) folder, and the SDK cannot tell one from a
# classic folder in that list. include_nsf: true adds the NSF folders that one unfiltered get_secret returns.
# The folder name is not asserted: reading an AES-GCM root name is KSM-1686.
RSpec.describe KeeperSecretsManager::Core::SecretsManager do
  let(:app_key) { KeeperSecretsManager::Crypto.generate_encryption_key_bytes }
  let(:nsf_key) { KeeperSecretsManager::Crypto.generate_encryption_key_bytes }
  let(:requests) { [] }

  let(:config) do
    KeeperSecretsManager::Storage::InMemoryStorage.new(
      'hostname' => 'mock.keepersecurity.com',
      'clientId' => 'mock-client-id',
      'privateKey' => Base64.strict_encode64(SecureRandom.random_bytes(32)),
      'appKey' => Base64.strict_encode64(app_key),
      'serverPublicKeyId' => '10'
    )
  end

  let(:classic_root) { nsf_get_folders_root('classicFolder________A', app_key: app_key, name: 'Classic') }
  let(:nsf_entry) do
    nsf_folder_entry('nsfFolder___________AA', app_key: app_key, name: 'Drive', folder_key: nsf_key,
                     record_uid: 'nsfRecord__________AA')
  end

  let(:legacy_entry) do
    nsf_folder_entry('legacyFolder________AA', app_key: app_key, record_uid: 'legacyRecord_______AA')
  end

  def manager_for(folders_body, secret_body)
    post = nsf_routed_post({ 'get_folders' => folders_body, 'get_secret' => secret_body }, requests)
    described_class.new(config: config, custom_post_function: post, logger: Logger.new(StringIO.new))
  end

  it 'sends only get_folders and marks no folder as NSF by default' do
    manager = manager_for({ 'folders' => [classic_root] }, { 'folders' => [nsf_entry] })

    folders = manager.get_folders

    expect(requests.map(&:first)).to eq(['get_folders'])
    expect(folders.map(&:uid)).to eq(['classicFolder________A'])
    expect(folders.map(&:is_drive)).to eq([false])
  end

  it 'adds only the NSF folders of one unfiltered get_secret request when include_nsf is true' do
    manager = manager_for({ 'folders' => [classic_root] }, { 'folders' => [nsf_entry, legacy_entry] })

    folders = manager.get_folders(include_nsf: true).to_h { |f| [f.uid, f] }

    expect(requests.map(&:first)).to eq(%w[get_folders get_secret])
    expect(requests.last.last['requestedFolders']).to be_nil
    expect(requests.last.last['requestedRecords']).to be_nil
    expect(folders.keys).to contain_exactly('classicFolder________A', 'nsfFolder___________AA')
    expect(folders['classicFolder________A'].is_drive).to be(false)
    nsf = folders['nsfFolder___________AA']
    expect([nsf.is_drive, nsf.parent_uid, nsf.folder_key]).to eq([true, nil, nsf_key])
  end

  it 'lists a folder that both responses return once, as the NSF copy' do
    stale = nsf_get_folders_root('nsfFolder___________AA', app_key: app_key, name: 'Stale')
    manager = manager_for({ 'folders' => [stale, classic_root] }, { 'folders' => [nsf_entry] })

    folders = manager.get_folders(include_nsf: true)

    expect(folders.map(&:uid)).to contain_exactly('classicFolder________A', 'nsfFolder___________AA')
    nsf = folders.find { |f| f.uid == 'nsfFolder___________AA' }
    expect([nsf.is_drive, nsf.folder_key]).to eq([true, nsf_key])
  end
end
