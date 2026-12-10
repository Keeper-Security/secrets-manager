# frozen_string_literal: true

require 'spec_helper'

# The SDK does not write to an NSF (Keeper Drive) folder. create_folder and update_folder raise before they
# build a request, and delete_folder sends no request for an NSF folder UID.
RSpec.describe KeeperSecretsManager::Core::SecretsManager do
  let(:app_key) { KeeperSecretsManager::Crypto.generate_encryption_key_bytes }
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

  let(:classic_uid) { 'classicFolder________A' }
  let(:nsf_uid) { 'nsfFolder___________AA' }
  let(:classic_root) { nsf_get_folders_root(classic_uid, app_key: app_key, name: 'Classic') }

  let(:nsf_folder) do
    KeeperSecretsManager::Dto::KeeperFolder.new(
      uid: nsf_uid, name: 'Drive', folder_key: KeeperSecretsManager::Crypto.generate_encryption_key_bytes
    ).tap { |f| f.is_drive = true }
  end

  # Answers every request at post_query and logs [path, payload hash]. The responses are the decrypted bodies.
  def manager_for(responses)
    manager = described_class.new(config: config, logger: Logger.new(StringIO.new))
    allow(manager).to receive(:post_query) do |path, payload, *_rest|
      requests << [path, JSON.parse(JSON.generate(payload.to_h))]
      JSON.generate(responses.fetch(path))
    end
    manager
  end

  it 'create_folder raises the NSF refusal and sends no request when the parent is an NSF folder' do
    manager = manager_for({})

    expect { manager.create_folder('New', parent_uid: nsf_uid, folders: [nsf_folder]) }
      .to raise_error(KeeperSecretsManager::Error,
                      'Unable to create folder - the SDK cannot create a folder in an NSF (Keeper Drive) folder.')
    expect(requests).to be_empty
  end

  it 'update_folder raises the NSF refusal and sends no request for an NSF folder' do
    manager = manager_for({})

    expect { manager.update_folder(nsf_uid, 'Renamed', folders: [nsf_folder]) }
      .to raise_error(KeeperSecretsManager::Error,
                      'Unable to update folder - the SDK cannot update an NSF (Keeper Drive) folder.')
    expect(requests).to be_empty
  end

  it 'delete_folder sends only the listed folders and answers an NSF folder UID with doesnt_exist locally' do
    server_item = { 'folderUid' => classic_uid, 'responseCode' => 'ok', 'errorMessage' => '' }
    listing = build_folders_response(
      app_key: app_key,
      folders: [{ uid: 'sharedRoot___________A', parent: nil, name: 'Shared' },
                { uid: classic_uid, parent: 'sharedRoot___________A', name: 'Sub', cipher: :cbc }]
    )
    manager = manager_for({ 'get_folders' => JSON.parse(listing[:json]),
                            'delete_folder' => { 'folders' => [server_item] } })

    results = manager.delete_folder([nsf_uid, classic_uid])

    expect(requests.map(&:first)).to eq(%w[get_folders delete_folder])
    expect(requests.last.last['folderUids']).to eq([classic_uid])
    expect(results.map { |r| [r['folderUid'], r['responseCode']] })
      .to eq([[nsf_uid, 'doesnt_exist'], [classic_uid, 'ok']])
    expect(results.first['errorMessage'])
      .to eq("Folder [#{nsf_uid}] is either not associated with this device, has already been deleted, " \
             "or doesn't exist")
  end

  it 'delete_folder sends no delete request when no UID is a listed folder' do
    manager = manager_for({ 'get_folders' => { 'folders' => [classic_root] } })

    results = manager.delete_folder(nsf_uid)

    expect(requests.map(&:first)).to eq(['get_folders'])
    expect(results.map { |r| r['responseCode'] }).to eq(['doesnt_exist'])
  end
end
