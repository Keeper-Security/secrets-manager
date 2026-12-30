# frozen_string_literal: true

require 'spec_helper'
require 'json'
require 'base64'
require 'securerandom'

# update_secret and update_secret_with_options send the revision of the given record, not the
# current revision on the server. The backend can then refuse an update from an old copy ("out of sync").
RSpec.describe KeeperSecretsManager::Core::SecretsManager, 'update_secret revision' do
  let(:config) do
    KeeperSecretsManager::Storage::InMemoryStorage.new(
      'hostname' => 'mock.keepersecurity.com',
      'clientId' => 'mock-client-id',
      'privateKey' => Base64.strict_encode64(SecureRandom.random_bytes(32)),
      'appKey' => Base64.strict_encode64(SecureRandom.random_bytes(32)),
      'serverPublicKeyId' => '10'
    )
  end
  let(:manager) { described_class.new(config: config, logger: Logger.new(nil)) }
  let(:record_uid) { 'REVISION_UID_0001' }
  let(:record_key) { KeeperSecretsManager::Crypto.generate_encryption_key_bytes }
  let(:out_of_sync) { "Record #{record_uid} is out of sync" }

  def build_record(revision:, key: nil, title: 'Caller copy')
    record = KeeperSecretsManager::Dto::KeeperRecord.new(
      'recordUid' => record_uid,
      'data' => { 'title' => title, 'type' => 'login', 'fields' => [], 'custom' => [] },
      'revision' => revision
    )
    if key
      record.instance_variable_set(:@record_key, key)
    end
    record
  end

  # A newer copy on the server, as get_secrets returns it.
  let(:server_copy) { build_record(revision: 99, key: record_key, title: 'Server copy') }

  # Record each [path, payload] that post_query receives.
  def capture_posts
    sent = []
    allow(manager).to receive(:post_query) do |path, payload, *_rest|
      sent << [path, payload]
      ''
    end
    sent
  end

  def update_payload(sent)
    sent.find { |path, _| path == 'update_secret' }&.last
  end

  # Stub post_function with the backend reply to an old revision (HTTP 403, same error and message).
  # The real post_query code then handles the reply. Returns the paths that the SDK posted.
  def refuse_as_out_of_sync
    body = JSON.generate('error' => 'access_denied', 'message' => out_of_sync)
    paths = []
    allow(manager).to receive(:post_function) do |url, *_rest|
      paths << url.to_s.split('/').last
      KeeperSecretsManager::Dto::KSMHttpResponse.new(status_code: 403, data: body)
    end
    paths
  end

  # A fake backend for a round trip. It stores the encrypted data of each update as sent,
  # gives the record a new revision, and refuses an old revision. get_secrets decrypts the
  # stored data with the SDK code (decrypt_record), as it does for a real reply.
  def serve_round_trip(data, revision:)
    wrap_key = KeeperSecretsManager::Crypto.generate_encryption_key_bytes
    encrypt = ->(bytes, key) { Base64.strict_encode64(KeeperSecretsManager::Crypto.encrypt_aes_gcm(bytes, key)) }
    server = {
      'recordUid' => record_uid, 'revision' => revision,
      'recordKey' => encrypt.call(record_key, wrap_key), 'data' => encrypt.call(JSON.generate(data), record_key)
    }
    allow(manager).to receive(:post_query) do |path, payload, *_rest|
      if path == 'update_secret'
        unless payload.revision == server['revision']
          raise KeeperSecretsManager::ErrorFactory.from_server_response('access_denied', out_of_sync)
        end

        server['data'] = payload.data
        server['revision'] += 1
      end
      ''
    end
    allow(manager).to receive(:get_secrets) { [manager.send(:decrypt_record, server, wrap_key)] }
  end

  describe '#update_secret_with_options' do
    it "sends the caller's revision, not the revision a fresh fetch would return" do
      allow(manager).to receive(:get_secrets).and_return([server_copy])
      sent = capture_posts

      manager.update_secret_with_options(build_record(revision: 42, key: record_key))

      expect(update_payload(sent).revision).to eq(42)
      expect(manager).not_to have_received(:get_secrets)
    end

    it "fetches only the key when the caller's record has none, and keeps the caller's revision" do
      allow(manager).to receive(:get_secrets).and_return([server_copy])
      sent = capture_posts

      manager.update_secret_with_options(build_record(revision: 42))

      expect(manager).to have_received(:get_secrets).with([record_uid]).once
      payload = update_payload(sent)
      expect(payload.revision).to eq(42)
      decrypted = KeeperSecretsManager::Crypto.decrypt_aes_gcm(Base64.decode64(payload.data), record_key)
      expect(JSON.parse(decrypted)['title']).to eq('Caller copy')
    end

    it 'uses the revision and record key of a hash record' do
      allow(manager).to receive(:get_secrets).and_return([server_copy])
      sent = capture_posts

      manager.update_secret_with_options(
        { 'uid' => record_uid, 'revision' => 7, 'record_key' => record_key, 'title' => 'Hash', 'type' => 'login' }
      )

      payload = update_payload(sent)
      expect(payload.revision).to eq(7)
      expect(manager).not_to have_received(:get_secrets)
      decrypted = JSON.parse(KeeperSecretsManager::Crypto.decrypt_aes_gcm(Base64.decode64(payload.data), record_key))
      expect(decrypted).to eq('title' => 'Hash', 'type' => 'login')
    end

    it 'uses the revision and record key of a hash record with symbol keys' do
      allow(manager).to receive(:get_secrets).and_return([server_copy])
      sent = capture_posts

      manager.update_secret_with_options(
        { uid: record_uid, revision: 7, record_key: record_key, title: 'Hash', type: 'login' }
      )

      payload = update_payload(sent)
      expect(payload.revision).to eq(7)
      expect(manager).not_to have_received(:get_secrets)
      decrypted = JSON.parse(KeeperSecretsManager::Crypto.decrypt_aes_gcm(Base64.decode64(payload.data), record_key))
      expect(decrypted).to eq('title' => 'Hash', 'type' => 'login')
    end

    it 'uses the current revision for a hash that carries none, as before' do
      allow(manager).to receive(:get_secrets).and_return([server_copy])
      sent = capture_posts

      manager.update_secret_with_options({ 'uid' => record_uid, 'title' => 'Hash', 'type' => 'login' })

      expect(manager).to have_received(:get_secrets).with([record_uid]).once
      expect(update_payload(sent).revision).to eq(99)
    end

    it 'uses the current revision for a hash with a record key and no revision' do
      allow(manager).to receive(:get_secrets).and_return([server_copy])
      sent = capture_posts

      manager.update_secret_with_options(
        { 'uid' => record_uid, 'record_key' => record_key, 'title' => 'Hash', 'type' => 'login' }
      )

      expect(manager).to have_received(:get_secrets).with([record_uid]).once
      expect(update_payload(sent).revision).to eq(99)
    end

    it 'uses the current revision for a record built without a revision' do
      allow(manager).to receive(:get_secrets).and_return([server_copy])
      sent = capture_posts
      record = KeeperSecretsManager::Dto::KeeperRecord.new(
        'recordUid' => record_uid,
        'data' => { 'title' => 'Built', 'type' => 'login', 'fields' => [], 'custom' => [] }
      )

      manager.update_secret_with_options(record)

      expect(record.revision).to eq(0)
      expect(manager).to have_received(:get_secrets).with([record_uid]).once
      expect(update_payload(sent).revision).to eq(99)
    end

    it "keeps the caller's record key when it reads the record only for the revision" do
      allow(manager).to receive(:get_secrets).and_return([server_copy])
      sent = capture_posts
      caller_key = KeeperSecretsManager::Crypto.generate_encryption_key_bytes

      manager.update_secret_with_options(build_record(revision: 0, key: caller_key))

      expect(manager).to have_received(:get_secrets).with([record_uid]).once
      payload = update_payload(sent)
      expect(payload.revision).to eq(99)
      decrypted = KeeperSecretsManager::Crypto.decrypt_aes_gcm(Base64.decode64(payload.data), caller_key)
      expect(JSON.parse(decrypted)['title']).to eq('Caller copy')
    end

    it 'reads only the key for a hash with a revision, and keeps the hash revision' do
      allow(manager).to receive(:get_secrets).and_return([server_copy])
      sent = capture_posts

      manager.update_secret_with_options({ 'uid' => record_uid, 'revision' => 7, 'title' => 'Hash', 'type' => 'login' })

      expect(manager).to have_received(:get_secrets).with([record_uid]).once
      payload = update_payload(sent)
      expect(payload.revision).to eq(7)
      decrypted = JSON.parse(KeeperSecretsManager::Crypto.decrypt_aes_gcm(Base64.decode64(payload.data), record_key))
      expect(decrypted).to eq('title' => 'Hash', 'type' => 'login')
    end

    it 'raises RecordNotFoundError and sends nothing when the read finds no record' do
      allow(manager).to receive(:get_secrets).and_return([])
      sent = capture_posts

      expect { manager.update_secret_with_options({ 'uid' => record_uid, 'title' => 'Hash', 'type' => 'login' }) }
        .to raise_error(KeeperSecretsManager::RecordNotFoundError, /#{record_uid} not found/)
      expect(sent).to be_empty
    end

    it 'raises and sends nothing when the read gives a record with no record key' do
      allow(manager).to receive(:get_secrets).and_return([build_record(revision: 99)])
      sent = capture_posts

      expect { manager.update_secret_with_options(build_record(revision: 42)) }
        .to raise_error(KeeperSecretsManager::Error, /Record key not available/)
      expect(sent).to be_empty
    end

    it 'sends a String revision of digits as an Integer' do
      sent = capture_posts
      record = build_record(revision: 42, key: record_key)
      record.revision = '42'

      manager.update_secret_with_options(record)
      manager.update_secret_with_options({ 'uid' => record_uid, 'revision' => '7', 'record_key' => record_key })

      revisions = sent.map { |_, payload| payload.to_h['revision'] }
      expect(revisions).to eq([42, 7])
    end

    ['abc', '', '-1', -1, 7.5, '7.0', "7\n", true].each do |bad|
      it "raises ArgumentError before any request for the revision #{bad.inspect}" do
        allow(manager).to receive(:get_secrets).and_return([server_copy])
        sent = capture_posts
        record = build_record(revision: 42, key: record_key)
        record.revision = bad

        expect { manager.update_secret_with_options(record) }
          .to raise_error(ArgumentError, /not a whole number of 0 or more/)
        expect { manager.update_secret_with_options({ 'uid' => record_uid, 'revision' => bad, 'title' => 'Hash' }) }
          .to raise_error(ArgumentError, /not a whole number of 0 or more/)
        expect(manager).not_to have_received(:get_secrets)
        expect(sent).to be_empty
      end
    end

    it 'raises the backend refusal of a stale revision' do
      paths = refuse_as_out_of_sync

      expect { manager.update_secret_with_options(build_record(revision: 42, key: record_key)) }
        .to raise_error(KeeperSecretsManager::ServerError) { |e|
          expect(e.result_code).to eq('access_denied')
          expect(e.message).to eq(out_of_sync)
        }
      expect(paths).to eq(['update_secret'])
    end
  end

  describe '#update_secret' do
    it 'raises the refusal, does not finalize, and keeps the local revision' do
      refuse_as_out_of_sync
      allow(manager).to receive(:complete_transaction)
      allow(manager).to receive(:get_secrets).and_return([server_copy])
      record = build_record(revision: 42, key: record_key)

      expect { manager.update_secret(record) }.to raise_error(KeeperSecretsManager::ServerError, out_of_sync)

      expect(manager).not_to have_received(:complete_transaction)
      expect(record.revision).to eq(42)
    end

    it "sends the caller's revision and then refreshes the local revision" do
      sent = capture_posts
      allow(manager).to receive(:get_secrets).and_return([build_record(revision: 43, key: record_key)])
      record = build_record(revision: 42, key: record_key)

      expect(manager.update_secret(record)).to be true

      expect(update_payload(sent).revision).to eq(42)
      expect(sent.map(&:first).first).to eq('update_secret')
      expect(record.revision).to eq(43)
    end

    it 'keeps the local revision when another client changed the record after the update' do
      sent = capture_posts
      other_copy = build_record(revision: 43, key: record_key, title: 'Other client copy')
      allow(manager).to receive(:get_secrets).and_return([other_copy])
      record = build_record(revision: 42, key: record_key)

      expect(manager.update_secret(record)).to be true

      expect(update_payload(sent).revision).to eq(42)
      expect(record.revision).to eq(42)
    end

    {
      'a field value with symbol keys' => ->(record) { record.set_field('name', { first: 'Ann', last: 'Lee' }) },
      'a new field with symbol keys' => ->(record) { record.fields << { type: 'url', value: ['https://example.com'] } },
      'custom set to nil' => ->(record) { record.custom = nil }
    }.each do |change, apply|
      it "refreshes the local revision after an update with #{change}" do
        serve_round_trip({ 'title' => 'T', 'type' => 'login', 'fields' => [], 'custom' => [] }, revision: 42)
        record = manager.get_secrets.first
        apply.call(record)

        expect(manager.update_secret(record)).to be true
        expect(record.revision).to eq(43)
        expect(manager.update_secret(record)).to be true
        expect(record.revision).to eq(44)
      end
    end
  end

  describe '#save with a hash record' do
    it 'saves a hash that has a record key and a revision, without a read' do
      allow(manager).to receive(:get_secrets)
      sent = capture_posts

      result = manager.save(
        { 'uid' => record_uid, 'revision' => 7, 'record_key' => record_key, 'title' => 'Hash', 'type' => 'login' },
        transaction_type: 'rotation'
      )

      expect(result).to be true
      expect(sent.map(&:first)).to eq(['update_secret'])
      payload = update_payload(sent)
      expect(payload.revision).to eq(7)
      expect(payload.transaction_type).to eq('rotation')
      decrypted = JSON.parse(KeeperSecretsManager::Crypto.decrypt_aes_gcm(Base64.decode64(payload.data), record_key))
      expect(decrypted).to eq('title' => 'Hash', 'type' => 'login')
      expect(manager).not_to have_received(:get_secrets)
    end

    it 'saves a hash with symbol keys and a String revision' do
      sent = capture_posts

      manager.save_with_options(
        { uid: record_uid, revision: '7', record_key: record_key, title: 'Hash', type: 'login' }
      )

      payload = update_payload(sent)
      expect(payload.to_h['revision']).to eq(7)
      decrypted = JSON.parse(KeeperSecretsManager::Crypto.decrypt_aes_gcm(Base64.decode64(payload.data), record_key))
      expect(decrypted).to eq('title' => 'Hash', 'type' => 'login')
    end

    it 'raises for a hash with no record key, as before' do
      sent = capture_posts

      expect { manager.save({ 'uid' => record_uid, 'revision' => 7, 'title' => 'Hash' }) }
        .to raise_error(KeeperSecretsManager::Error, /Record key not available/)
      expect(sent).to be_empty
    end

    it 'raises ArgumentError for a hash revision that is not a whole number, before the key check' do
      sent = capture_posts

      expect { manager.save({ 'uid' => record_uid, 'revision' => 'abc', 'record_key' => record_key }) }
        .to raise_error(ArgumentError, /not a whole number of 0 or more/)
      expect { manager.save({ 'uid' => record_uid, 'revision' => 'abc' }) }
        .to raise_error(ArgumentError, /not a whole number of 0 or more/)
      expect(sent).to be_empty
    end

    [nil, 0, '0'].each do |missing|
      it "raises ArgumentError for a hash with the revision #{missing.inspect}, because save does not read the record" do
        allow(manager).to receive(:get_secrets)
        sent = capture_posts

        expect { manager.save({ 'uid' => record_uid, 'revision' => missing, 'record_key' => record_key }) }
          .to raise_error(ArgumentError, /needs a revision/)
        expect(manager).not_to have_received(:get_secrets)
        expect(sent).to be_empty
      end
    end

    it 'sends no revision for a KeeperRecord with a nil revision, as before' do
      sent = capture_posts
      record = build_record(revision: 42, key: record_key)
      record.revision = nil

      expect(manager.save_with_options(record)).to be true
      expect(update_payload(sent).to_h).not_to have_key('revision')
    end
  end
end
