# frozen_string_literal: true

require 'spec_helper'
require 'base64'
require 'fileutils'
require 'json'
require 'logger'
require 'openssl'
require 'securerandom'
require 'stringio'
require 'tmpdir'

# KSM-2092: federated (OIDC) clients. A configuration with authType "oauth" has no private key; each
# request carries an OIDC token encrypted with that request's transmission key as
# "Authorization: EncryptedBearer <base64>". These specs drive the public API through the real
# post_function. Only the socket is replaced: a fake server reads the Net::HTTP request, decrypts the
# body and the bearer token with the attempt's transmission key, and answers from a queue.
RSpec.describe 'Federated (OIDC) client authentication' do
  ksm = KeeperSecretsManager

  def ksm
    KeeperSecretsManager
  end

  def sm_class
    KeeperSecretsManager::Core::SecretsManager
  end

  def crypto
    KeeperSecretsManager::Crypto
  end

  def utils
    KeeperSecretsManager::Utils
  end

  # A token with the shape of a compact signed JWT. The backend checks the signature; the SDK
  # only checks the shape.
  def fake_jwt(tag)
    enc = ->(s) { Base64.urlsafe_encode64(s, padding: false) }
    "#{enc.call('{"alg":"RS256","typ":"JWT"}')}.#{enc.call(%({"sub":"#{tag}"}))}.#{enc.call("signature-#{tag}")}"
  end

  # Records every request with its decrypted body and bearer token, and answers each one with the
  # next queued reply (or with the result of a reply rule, for concurrent callers).
  class OidcFakeServer
    Request = Struct.new(:path, :authorization, :public_key_id, :transmission_key, :token, :body,
                         keyword_init: true)

    attr_reader :requests
    attr_accessor :rule

    def initialize(app_key)
      @app_key = app_key
      @keys = {}
      @replies = []
      @requests = []
      @mutex = Mutex.new
    end

    def remember(transmission_key)
      @mutex.synchronize { @keys[Base64.strict_encode64(transmission_key.encrypted_key)] = transmission_key.key }
    end

    def reply(&block)
      @replies << block
    end

    def records(count = 1)
      count.times do
        reply { |tk| [200, encrypt_reply(records_reply, tk)] }
      end
    end

    def empty
      reply { [200, ''] }
    end

    def plain(status, body)
      reply { [status, body] }
    end

    def throttled
      plain(403, '{"error":"throttled","message":"throttled"}')
    end

    def key_rotation(key_id)
      plain(403, %({"error":"key","key_id":#{key_id}}))
    end

    def records_reply
      record_key = SecureRandom.random_bytes(32)
      data = { 'title' => 'OIDC Record', 'type' => 'login', 'fields' => [
        { 'type' => 'login', 'value' => ['oidc-login'] },
        { 'type' => 'password', 'value' => ['oidc-password'] }
      ], 'custom' => [] }
      { 'records' => [{
        'recordUid' => 'OidcRecordUidAAAAAAAAA', 'revision' => 1,
        'recordKey' => Base64.strict_encode64(KeeperSecretsManager::Crypto.encrypt_aes_gcm(record_key, @app_key)),
        'data' => Base64.strict_encode64(KeeperSecretsManager::Crypto.encrypt_aes_gcm(JSON.generate(data), record_key))
      }], 'folders' => [] }
    end

    def encrypt_reply(hash, transmission_key)
      KeeperSecretsManager::Crypto.encrypt_aes_gcm(JSON.generate(hash), transmission_key)
    end

    # Net::HTTP#request replacement.
    def handle(request)
      @mutex.synchronize do
        tk = @keys.fetch(request['TransmissionKey']) { raise 'request with an unknown transmission key' }
        rec = Request.new(path: URI(request.path).path, authorization: request['Authorization'],
                          public_key_id: request['PublicKeyId'], transmission_key: request['TransmissionKey'])
        rec.body = JSON.parse(KeeperSecretsManager::Crypto.decrypt_aes_gcm(request.body, tk))
        if rec.authorization.to_s.start_with?('EncryptedBearer ')
          sealed = Base64.strict_decode64(rec.authorization.delete_prefix('EncryptedBearer '))
          rec.token = KeeperSecretsManager::Crypto.decrypt_aes_gcm(sealed, tk).force_encoding(Encoding::UTF_8)
        end
        @requests << rec
        handler = rule || @replies.shift
        status, body = handler ? handler.call(tk, rec) : [500, '{"error":"test","message":"no reply queued"}']
        response = Net::HTTPResponse::CODE_TO_OBJ.fetch(status.to_s).new('1.1', status.to_s, 'test')
        response.instance_variable_set(:@read, true)
        response.instance_variable_set(:@body, body)
        response
      end
    end
  end

  let(:log) { StringIO.new }
  let(:logger) { Logger.new(log) }
  let(:owner_public_key) { crypto.generate_ecc_keys[:public_key_str] }

  oidc_env = %w[KSM_OIDC_TOKEN_FILE KSM_OIDC_TOKEN KSM_CONFIG KSM_TOKEN KSM_AUTHTYPE KSM_CLIENTID KSM_APPKEY
                KSM_HOSTNAME KSM_SERVERPUBLICKEYID KSM_APPOWNERPUBLICKEY HTTPS_PROXY https_proxy]
  around do |example|
    saved = oidc_env.to_h { |k| [k, ENV.fetch(k, nil)] }
    oidc_env.each { |k| ENV.delete(k) }
    example.run
  ensure
    saved.each { |k, v| v.nil? ? ENV.delete(k) : ENV[k] = v }
  end

  def oidc_config(owner_key: true)
    app_key = SecureRandom.random_bytes(32)
    cfg = {
      'hostname' => 'oidc.example.invalid',
      'clientId' => Base64.strict_encode64(SecureRandom.random_bytes(64)),
      'appKey' => Base64.strict_encode64(app_key),
      'authType' => 'oauth'
    }
    cfg['appOwnerPublicKey'] = owner_public_key if owner_key
    [cfg, app_key]
  end

  # Routes the client's HTTP traffic to +server+ and makes the throttle waits instant.
  def attach(manager, server)
    allow(manager).to receive(:generate_transmission_key).and_wrap_original do |original, *args|
      original.call(*args).tap { |tk| server.remember(tk) }
    end
    http = double('http').as_null_object
    allow(http).to receive(:request) { |request| server.handle(request) }
    allow(manager).to receive(:create_http_client).and_return(http)
    allow(manager).to receive(:sleep)
    allow(manager).to receive(:rand).and_return(0)
    manager
  end

  def oidc_client(cfg = nil, app_key = nil, storage: nil, **options)
    cfg, app_key = oidc_config if cfg.nil?
    storage ||= ksm::Storage::InMemoryStorage.new(cfg)
    server = OidcFakeServer.new(app_key)
    manager = sm_class.new(config: storage, logger: logger, log_level: Logger::DEBUG, **options)
    [attach(manager, server), server]
  end

  def signature_config
    ksm::Storage::InMemoryStorage.new(
      'hostname' => 'sig.example.invalid',
      'clientId' => Base64.strict_encode64('signature-client'),
      'appKey' => Base64.strict_encode64(SecureRandom.random_bytes(32)),
      'privateKey' => Base64.strict_encode64(OpenSSL::PKey::EC.generate('prime256v1').private_to_der),
      'serverPublicKeyId' => '10'
    )
  end

  # Filesystem features that Windows lacks (or that need extra rights there). The specs that use them
  # skip, so the suite still loads and runs on Windows.
  def skip_without_symlinks
    skip 'symbolic links need POSIX' if Gem.win_platform?
  end

  def skip_without_fifos
    skip 'no FIFOs on this platform' if Gem.win_platform? || !File.respond_to?(:mkfifo)
  end

  def skip_without_posix_permissions
    skip 'needs POSIX permissions' if Gem.win_platform?
    skip 'root can read and write any file' if Process.euid.zero?
  end

  # Writes +cfg+ to a read-only file in a read-only directory, like a mounted Secret, and yields its
  # path. As root the modes do not stop a write, so callers also check that none is attempted.
  def with_read_only_config(cfg)
    Dir.mktmpdir do |dir|
      path = File.join(dir, 'ksm-config.json')
      File.write(path, JSON.generate(cfg))
      unless Gem.win_platform?
        File.chmod(0o400, path)
        File.chmod(0o500, dir)
      end
      yield path
    ensure
      File.chmod(0o700, dir) unless Gem.win_platform?
    end
  end

  def expect_no_leak(token, *texts)
    [token, *token.split('.')].each do |part|
      texts.each { |text| expect(text).not_to include(part), 'a token part leaked' }
    end
  end

  # ------------------------------------------------------------------ request shape

  describe 'request shape' do
    it 'sends the token as an EncryptedBearer, with no signature and no publicKey' do
      cfg, app_key = oidc_config
      token = fake_jwt('static')
      manager, server = oidc_client(cfg, app_key, oidc_token: token)
      server.records

      records = manager.get_secrets
      expect(records.length).to eq(1)
      expect(records.first.get_field_value_single('password')).to eq('oidc-password')

      rq = server.requests.first
      expect(rq.authorization).to start_with('EncryptedBearer ')
      expect(rq.authorization).not_to include('Signature')
      expect(rq.authorization.delete_prefix('EncryptedBearer ')).to match(%r{\A[A-Za-z0-9+/]+=*\z})
      expect(rq.token).to eq(token)
      expect(rq.authorization).not_to include(token)
      expect(rq.body).not_to have_key('publicKey')
      expect(rq.body['clientId']).to eq(cfg['clientId'])
      expect(rq.public_key_id).to eq('7')
      expect(rq.path).to end_with('/get_secret')
      expect(manager.oidc_config?).to be(true)
      expect_no_leak(token, log.string)
    end

    it 'sends the bearer on write requests too' do
      cfg, app_key = oidc_config
      token = fake_jwt('writes')
      manager, server = oidc_client(cfg, app_key, oidc_token: token)
      # Answer by path, so the test does not depend on how many reads an update makes.
      server.rule = lambda do |tk, rq|
        rq.path.end_with?('/get_secret') ? [200, server.encrypt_reply(server.records_reply, tk)] : [200, '']
      end

      record = manager.get_secrets.first
      record.notes = 'changed'
      manager.update_secret_with_options(record)
      folder = ksm::Dto::KeeperFolder.new('folderUid' => 'OidcFolderUidAAAAAAAAA',
                                          'folderKey' => SecureRandom.random_bytes(32))
      manager.create_secret_with_options(ksm::Dto::CreateOptions.new(folder_uid: folder.uid),
                                         { 'type' => 'login', 'title' => 'new', 'fields' => [] },
                                         folders: [folder])

      paths = server.requests.map { |r| r.path.split('/').last }
      expect(paths.first).to eq('get_secret')
      expect(paths.reject { |path| path == 'get_secret' }).to eq(%w[update_secret create_secret])
      server.requests.each do |rq|
        expect(rq.token).to eq(token)
        expect(rq.body).not_to have_key('publicKey')
      end
    end

    it 'keeps signing a key-pair configuration and warns that the token option is ignored' do
      config = signature_config
      manager = attach(sm_class.new(config: config, logger: logger, oidc_token: fake_jwt('ignored')),
                       server = OidcFakeServer.new(config.get_bytes('appKey')))
      server.records

      manager.get_secrets
      expect(server.requests.first.authorization).to start_with('Signature ')
      expect(server.requests.first.token).to be_nil
      expect(log.string).to include('not a federated')
      expect(manager.oidc_config?).to be(false)
    end

    it 'gives a custom post function the EncryptedBearer header' do
      cfg, app_key = oidc_config
      token = fake_jwt('custom-post')
      seen = nil
      post = lambda do |_url, tk, encrypted, _verify|
        seen = encrypted.authorization_header
        sealed = Base64.strict_decode64(seen.delete_prefix('EncryptedBearer '))
        expect(crypto.decrypt_aes_gcm(sealed, tk.key)).to eq(token)
        body = OidcFakeServer.new(app_key).then { |s| s.encrypt_reply(s.records_reply, tk.key) }
        ksm::Dto::KSMHttpResponse.new(status_code: 200, data: body)
      end
      manager = sm_class.new(config: ksm::Storage::InMemoryStorage.new(cfg), logger: logger,
                             custom_post_function: post, oidc_token: token)

      expect(manager.get_secrets.length).to eq(1)
      expect(seen).to start_with('EncryptedBearer ')
    end

    it 'keeps the Signature header for a signature payload' do
      payload = ksm::Dto::EncryptedPayload.new(encrypted_payload: 'x', signature: 'sig')
      expect(payload.authorization_header).to eq("Signature #{Base64.strict_encode64('sig')}")
    end

    it 'sends the EncryptedBearer through CachingPostFunction' do
      cfg, app_key = oidc_config
      token = fake_jwt('caching')
      server = OidcFakeServer.new(app_key)
      http = double('http').as_null_object
      allow(http).to receive(:request) { |request| server.handle(request) }
      allow(Net::HTTP).to receive(:new).and_return(http)
      allow(ksm::Cache).to receive(:save_cache)
      manager = sm_class.new(config: ksm::Storage::InMemoryStorage.new(cfg), logger: logger,
                             custom_post_function: ksm::CachingPostFunction, oidc_token: token)
      allow(manager).to receive(:generate_transmission_key).and_wrap_original do |original, *args|
        original.call(*args).tap { |tk| server.remember(tk) }
      end
      server.records

      expect(manager.get_secrets.length).to eq(1)
      expect(server.requests.first.token).to eq(token)
    end
  end

  # ------------------------------------------------------------------ token sources and retries

  describe 'token sources' do
    it 'calls the provider once per attempt, across a throttle and a key rotation' do
      issued = []
      provider = lambda do
        issued << fake_jwt("attempt-#{issued.length + 1}")
        "  #{issued.last}\n" # surrounding whitespace is trimmed
      end
      manager, server = oidc_client(oidc_token_provider: provider)
      server.throttled
      server.key_rotation(12)
      server.records

      manager.get_secrets
      expect(issued.length).to eq(3)
      expect(server.requests.map(&:token)).to eq(issued)
      expect(server.requests.last.public_key_id).to eq('12')
      expect(server.requests.map(&:transmission_key).uniq.length).to eq(3)
    end

    it 'reads the token file before every request and follows a ..data symlink swap' do
      skip_without_symlinks
      Dir.mktmpdir do |dir|
        # A Kubernetes projected token: <mount>/token -> ..data/token -> ..<timestamp>/token
        data1 = File.join(dir, '..2026_12_18_01')
        data2 = File.join(dir, '..2026_12_18_02')
        [data1, data2].each { |d| Dir.mkdir(d) }
        tok1 = fake_jwt('file-1')
        tok2 = fake_jwt('file-2')
        File.write(File.join(data1, 'token'), "#{tok1}\n")
        File.write(File.join(data2, 'token'), tok2)
        File.symlink(File.basename(data1), File.join(dir, '..data'))
        File.symlink(File.join('..data', 'token'), File.join(dir, 'token'))
        ENV['KSM_OIDC_TOKEN_FILE'] = File.join(dir, 'token')
        ENV['KSM_OIDC_TOKEN'] = fake_jwt('env-loses')

        manager, server = oidc_client
        server.records(2)
        manager.get_secrets
        # Rotate the way the kubelet does: swap the ..data link atomically.
        File.symlink(File.basename(data2), File.join(dir, '..data_tmp'))
        File.rename(File.join(dir, '..data_tmp'), File.join(dir, '..data'))
        manager.get_secrets

        expect(server.requests.map(&:token)).to eq([tok1, tok2])
      end
    end

    it 'falls back to KSM_OIDC_TOKEN, trimmed' do
      token = fake_jwt('env')
      ENV['KSM_OIDC_TOKEN'] = "\t#{token}\n"
      manager, server = oidc_client
      server.records
      manager.get_secrets
      expect(server.requests.first.token).to eq(token)
    end

    it 'uses KSM_OIDC_TOKEN in direct resolution when the provider is absent' do
      token = fake_jwt('direct-env')
      expect(ksm::Oidc.resolve_token(env: { 'KSM_OIDC_TOKEN' => token })).to eq([token, 'KSM_OIDC_TOKEN'])
    end

    it 'refuses a false provider in direct resolution instead of using KSM_OIDC_TOKEN' do
      ambient_token = fake_jwt('ambient')
      error = nil

      expect do
        ksm::Oidc.resolve_token(provider: false, env: { 'KSM_OIDC_TOKEN' => ambient_token })
      end.to raise_error(ksm::OidcTokenError) { |e| error = e }
      expect(error.token_source).to eq('the oidc_token_provider option')
      expect(error.cause).to be_nil
      expect_no_leak(ambient_token, error.message)
    end

    ['', '  '].each do |blank_token|
      it "refuses the explicit #{blank_token.inspect} token option instead of using KSM_OIDC_TOKEN" do
        ambient_token = fake_jwt('ambient')
        ENV['KSM_OIDC_TOKEN'] = ambient_token
        manager, server = oidc_client(oidc_token: blank_token)
        error = nil

        expect { manager.get_secrets }.to raise_error(ksm::OidcTokenError) { |e| error = e }
        expect(error.message).to include('from the oidc_token option is empty')
        expect(error.token_source).to eq('the oidc_token option')
        expect(error.cause).to be_nil
        expect(server.requests).to be_empty
        expect_no_leak(ambient_token, error.message, log.string)
      end
    end

    ['', '  '].each do |blank_path|
      it "refuses a set #{blank_path.inspect} token file instead of using KSM_OIDC_TOKEN" do
        ambient_token = fake_jwt('ambient')
        ENV['KSM_OIDC_TOKEN_FILE'] = blank_path
        ENV['KSM_OIDC_TOKEN'] = ambient_token
        manager, server = oidc_client
        error = nil

        expect { manager.get_secrets }.to raise_error(ksm::OidcTokenError) { |e| error = e }
        expect(error.message).to include('KSM_OIDC_TOKEN_FILE does not exist')
        expect(error.token_source).to eq('KSM_OIDC_TOKEN_FILE')
        expect(error.cause).to be_nil
        expect(server.requests).to be_empty
        expect_no_leak(ambient_token, error.message, log.string)
      end
    end

    it 'prefers the oidc_token option over the environment' do
      Dir.mktmpdir do |dir|
        File.write(File.join(dir, 'token'), fake_jwt('file'))
        ENV['KSM_OIDC_TOKEN_FILE'] = File.join(dir, 'token')
        ENV['KSM_OIDC_TOKEN'] = fake_jwt('env')
        token = fake_jwt('option')
        manager, server = oidc_client(oidc_token: token)
        server.records
        manager.get_secrets
        expect(server.requests.first.token).to eq(token)
      end
    end

    it 'prefers the provider over the environment' do
      ENV['KSM_OIDC_TOKEN'] = fake_jwt('env')
      token = fake_jwt('provider')
      manager, server = oidc_client(oidc_token_provider: -> { token })
      server.records
      manager.get_secrets
      expect(server.requests.first.token).to eq(token)
    end

    it 'prefers the token file over KSM_OIDC_TOKEN' do
      Dir.mktmpdir do |dir|
        token = fake_jwt('file-wins')
        File.write(File.join(dir, 'token'), token)
        ENV['KSM_OIDC_TOKEN_FILE'] = File.join(dir, 'token')
        ENV['KSM_OIDC_TOKEN'] = fake_jwt('env')
        manager, server = oidc_client
        server.records
        manager.get_secrets
        expect(server.requests.first.token).to eq(token)
      end
    end

    it 'accepts any object that responds to call' do
      token = fake_jwt('callable-object')
      provider = Object.new
      provider.define_singleton_method(:call) { token }
      manager, server = oidc_client(oidc_token_provider: provider)
      server.records
      manager.get_secrets
      expect(server.requests.first.token).to eq(token)
    end
  end

  # ------------------------------------------------------------------ config guards

  describe 'configuration guards' do
    def build(cfg, **options)
      sm_class.new(config: ksm::Storage::InMemoryStorage.new(cfg), logger: logger, **options)
    end

    [
      ['uppercase authType', ->(c) { c['authType'] = 'OAuth' }, {}, "must be 'oauth' in lowercase"],
      ['padded authType', ->(c) { c['authType'] = ' oauth ' }, {}, "must be 'oauth' in lowercase"],
      ['missing clientId', ->(c) { c.delete('clientId') }, {}, 'missing clientId'],
      ['blank appKey', ->(c) { c['appKey'] = ' ' }, {}, 'missing appKey'],
      ['missing appKey', ->(c) { c.delete('appKey') }, {}, 'missing appKey'],
      ['a one-time token', ->(_c) {}, { token: 'US:abcdefghijklmnop' }, 'one-time access token cannot be used'],
      ['both token options', ->(_c) {}, { oidc_token: 'a.b.c', oidc_token_provider: -> { 'a.b.c' } }, 'not both'],
      ['a provider and a blank token option', ->(_c) {}, { oidc_token: ' ', oidc_token_provider: -> { 'a.b.c' } }, 'not both'],
      ['an explicit nil provider', ->(_c) {}, { oidc_token_provider: nil }, 'must respond to call'],
      ['a false provider', ->(_c) {}, { oidc_token_provider: false }, 'must respond to call'],
      ['a provider without call', ->(_c) {}, { oidc_token_provider: 'a.b.c' }, 'must respond to call'],
      ['an explicit nil oidc_token', ->(_c) {}, { oidc_token: nil }, 'must be a String'],
      ['a non-String oidc_token', ->(_c) {}, { oidc_token: 42 }, 'must be a String']
    ].each do |name, mutate, options, message|
      it "refuses #{name} before any request" do
        cfg, = oidc_config
        mutate.call(cfg)
        expect(Net::HTTP).not_to receive(:new)
        expect { build(cfg, **options) }.to raise_error(ksm::ConfigurationError, /#{Regexp.escape(message)}/)
      end
    end

    it 'signs a configuration whose authType is something else, as before' do
      config = signature_config
      config.save_string('authType', 'keypair')
      server = OidcFakeServer.new(config.get_bytes('appKey'))
      manager = attach(sm_class.new(config: config, logger: logger), server)
      server.records
      manager.get_secrets
      expect(server.requests.first.authorization).to start_with('Signature ')
    end

    it 'refuses a one-time token before writing anything into a file configuration' do
      Dir.mktmpdir do |dir|
        cfg, = oidc_config
        path = File.join(dir, 'ksm-config.json')
        File.write(path, JSON.generate(cfg))
        before = File.binread(path)
        expect(Net::HTTP).not_to receive(:new)
        expect do
          ksm.from_token('US:abcdefghijklmnopqrstuvwxyz012345',
                         config: ksm::Storage::FileStorage.new(path), hostname: 'x.example', logger: logger)
        end.to raise_error(ksm::ConfigurationError, /one-time access token/)
        expect(File.binread(path)).to eq(before)
      end
    end

    it 'checks the configuration again before each request' do
      manager, server = oidc_client(oidc_token: fake_jwt('recheck'))
      manager.config.delete('appKey')
      expect { manager.get_secrets }.to raise_error(ksm::ConfigurationError, /missing appKey/)
      manager.config.save_string('appKey', Base64.strict_encode64('k' * 32))
      manager.config.save_string('authType', 'OAUTH')
      expect { manager.get_secrets }.to raise_error(ksm::ConfigurationError, /lowercase/)
      expect(server.requests).to be_empty
    end
  end

  # ------------------------------------------------------------------ token guards

  describe 'token guards' do
    long_token = "#{'a' * ksm::Oidc::TOKEN_MAX_LENGTH}.b.c"
    [
      ['no source', {}, {}, 'No OIDC token source is configured'],
      ['a provider error', { oidc_token_provider: -> { raise IOError, 'very-secret-detail' } }, {},
       'Getting the OIDC token from the oidc_token_provider option failed (IOError)'],
      ['an empty provider token', { oidc_token_provider: -> { '  ' } }, {}, 'from the oidc_token_provider option is empty'],
      ['a provider returning nil', { oidc_token_provider: -> {} }, {}, 'is not a String'],
      ['not a JWT', { oidc_token: 'not-a-jwt' }, {}, 'from the oidc_token option is not a signed JWT'],
      ['two parts', { oidc_token: 'aaa.bbb' }, {}, 'is not a signed JWT'],
      ['four parts', { oidc_token: 'a.b.c.d' }, {}, 'is not a signed JWT'],
      ['an empty part', { oidc_token: 'a..c' }, {}, 'is not a signed JWT'],
      ['standard base64 characters', { oidc_token: 'aa+a.bbb.c/c' }, {}, 'is not a signed JWT'],
      ['padding', { oidc_token: 'aaa.bbb.ccc=' }, {}, 'is not a signed JWT'],
      ['an inner newline', { oidc_token: "aaa.bbb\n.ccc" }, {}, 'is not a signed JWT'],
      ['a too long token', { oidc_token: long_token }, {}, 'at most 16384 characters'],
      ['invalid UTF-8', { oidc_token: "aaa.b\xFFb.ccc".b }, {}, 'is not a signed JWT'],
      ['KSM_OIDC_TOKEN not a JWT', {}, { 'KSM_OIDC_TOKEN' => 'plain-secret' }, 'from KSM_OIDC_TOKEN is not a signed JWT']
    ].each do |name, options, env, message|
      it "fails for #{name} before any request, without the token in the error" do
        env.each { |k, v| ENV[k] = v }
        manager, server = oidc_client(**options)
        error = nil
        expect { manager.get_secrets }.to raise_error(ksm::OidcTokenError) { |e| error = e }
        expect(error.message).to include(message)
        expect(server.requests).to be_empty
        expect(error.message).not_to include('very-secret-detail')
        expect(error.cause).to be_nil
        secret = options[:oidc_token] || env['KSM_OIDC_TOKEN']
        expect(error.message).not_to include(secret) if secret.is_a?(String) && secret.length > 3
        expect(log.string).not_to include('very-secret-detail')
      end
    end

    it 'accepts a token of exactly 16384 characters' do
      token = "#{'a' * (ksm::Oidc::TOKEN_MAX_LENGTH - 4)}.b.c"
      manager, server = oidc_client(oidc_token: token)
      server.records
      manager.get_secrets
      expect(server.requests.first.token).to eq(token)
    end

    it 'names the source in the error' do
      manager, = oidc_client(oidc_token: 'bad')
      expect { manager.get_secrets }.to raise_error(ksm::OidcTokenError) { |e|
        expect(e.token_source).to eq('the oidc_token option')
      }
    end
  end

  # ------------------------------------------------------------------ token file guards

  describe 'token file guards' do
    around do |example|
      Dir.mktmpdir do |dir|
        @dir = dir
        example.run
      end
    end

    def run_with_token_file(path)
      ENV['KSM_OIDC_TOKEN_FILE'] = path
      ENV['KSM_OIDC_TOKEN'] = fake_jwt('must-not-fall-back')
      manager, server = oidc_client
      outcome = nil
      worker = Thread.new do
        manager.get_secrets
        outcome = :ok
      rescue StandardError => e
        outcome = e
      end
      raise 'get_secrets blocked reading the token file' unless worker.join(10)

      [outcome, server]
    end

    def expect_refused(path, message)
      error, server = run_with_token_file(path)
      expect(error).to be_a(ksm::OidcTokenError)
      expect(error.message).to include(message)
      expect(error.message).not_to include(@dir)
      expect(error.message).not_to include('very-secret-path-name')
      expect(error.token_source).to eq('KSM_OIDC_TOKEN_FILE')
      expect(error.cause).to be_nil
      expect(server.requests).to be_empty # no fallback to KSM_OIDC_TOKEN
    end

    it('refuses a missing file') { expect_refused(File.join(@dir, 'very-secret-path-name'), 'KSM_OIDC_TOKEN_FILE does not exist') }
    it('refuses a directory') { expect_refused(@dir, 'KSM_OIDC_TOKEN_FILE is not a regular file') }

    it 'refuses a file over the limit, counting the line end' do
      path = File.join(@dir, 'big')
      File.write(path, "#{'a' * ksm::Oidc::TOKEN_MAX_LENGTH}\n")
      expect_refused(path, 'larger than 16384 bytes')
    end

    it 'refuses an empty file' do
      path = File.join(@dir, 'empty')
      File.write(path, " \n")
      expect_refused(path, 'from KSM_OIDC_TOKEN_FILE is empty')
    end

    it 'refuses a file whose content is not a JWT, without the content in the error' do
      path = File.join(@dir, 'garbage')
      File.write(path, 'very-secret-path-name')
      expect_refused(path, 'from KSM_OIDC_TOKEN_FILE is not a signed JWT')
    end

    it 'refuses a FIFO without blocking' do
      path = File.join(@dir, 'fifo')
      skip_without_fifos
      File.mkfifo(path)
      expect_refused(path, 'is not a regular file')
    end

    it 'refuses a symlink to a FIFO without blocking' do
      skip_without_fifos
      skip_without_symlinks
      File.mkfifo(File.join(@dir, 'fifo'))
      File.symlink('fifo', File.join(@dir, 'link'))
      expect_refused(File.join(@dir, 'link'), 'is not a regular file')
    end

    it 'refuses a device' do
      skip 'no /dev/zero' unless File.chardev?('/dev/zero')
      expect_refused('/dev/zero', 'is not a regular file')
    end

    it 'refuses a dangling symlink' do
      skip_without_symlinks
      File.symlink('nowhere', File.join(@dir, 'dangling'))
      expect_refused(File.join(@dir, 'dangling'), 'does not exist')
    end

    it 'refuses an unreadable file' do
      skip_without_posix_permissions
      path = File.join(@dir, 'unreadable')
      File.write(path, fake_jwt('x'))
      File.chmod(0o000, path)
      expect_refused(path, 'permission denied')
    end

    it 'refuses a path that the open handle shows is no longer a regular file' do
      path = File.join(@dir, 'token')
      File.write(path, fake_jwt('swapped'))
      fifo_stat = File.stat(@dir)
      allow(File).to receive(:open).and_call_original
      allow(File).to receive(:open).with(path, anything, binmode: true).and_wrap_original do |original, *args, **kw, &block|
        original.call(*args, **kw) do |f|
          allow(f).to receive(:stat).and_return(fifo_stat)
          block.call(f)
        end
      end
      expect_refused(path, 'is not a regular file')
    end

    it 'accepts a file of exactly 16384 bytes, line end included' do
      path = File.join(@dir, 'exact')
      token = "#{'a' * (ksm::Oidc::TOKEN_MAX_LENGTH - 5)}.b.c"
      File.write(path, "#{token}\n")
      expect(File.size(path)).to eq(ksm::Oidc::TOKEN_MAX_LENGTH)
      ENV['KSM_OIDC_TOKEN_FILE'] = path
      manager, server = oidc_client
      server.records
      manager.get_secrets
      expect(server.requests.first.token).to eq(token)
    end
  end

  # ------------------------------------------------------------------ server errors

  describe 'server rejections' do
    [
      [403, '{"error":"access_denied","message":"Token is invalid"}', 'issuer, subject, audience'],
      [500, '{"error":"unknown","message":"Unable to verify token"}', 'signing keys'],
      [403, '{"error":"access_denied","message":"Federated authentication is not available"}',
       'not enabled on this Keeper server'],
      [403, '{"error":"access_denied","message":"Federated authentication is only allowed for general clients"}',
       'Keeper administrator'],
      [403, '{"error":"access_denied","message":"Secrets Manager access is not allowed for this client"}',
       'Keeper administrator'],
      [401, '{"result_code":"invalid_client","message":"Unable to validate Keeper application access"}', nil]
    ].each do |status, body, hint|
      it "reports #{body} with the status, the source and a hint" do
        token = fake_jwt('rejected')
        manager, server = oidc_client(oidc_token: token)
        server.plain(status, body)
        error = nil
        expect { manager.get_secrets }.to raise_error(ksm::OidcRequestError) { |e| error = e }

        server_body = JSON.parse(body)
        expect(error).to be_a(ksm::ServerError)
        expect(error.status_code).to eq(status)
        expect(error.result_code).to eq(server_body['error'] || server_body['result_code'])
        expect(error.server_message).to eq(server_body['message'])
        expect(error.token_source).to eq('the oidc_token option')
        expect(error.message).to include("HTTP #{status}", server_body['message'],
                                         'The SDK sent the token from the oidc_token option')
        hint ? expect(error.message).to(include(hint)) : expect(error.hint).to(be_nil)
        expect(error.cause).to be_a(ksm::ServerError)
        expect_no_leak(token, error.message, log.string, error.full_message)
      end
    end

    it 'names the environment source' do
      ENV['KSM_OIDC_TOKEN'] = fake_jwt('env-rejected')
      manager, server = oidc_client
      server.plain(403, '{"error":"access_denied","message":"Token is invalid"}')
      expect { manager.get_secrets }.to raise_error(ksm::OidcRequestError, /token from KSM_OIDC_TOKEN\./)
    end

    it 'adds the header size hint to a 400 HTML reply' do
      manager, server = oidc_client(oidc_token: fake_jwt('big'))
      server.plain(400, '<html><body>400 Request Header Or Cookie Too Large</body></html>')
      expect { manager.get_secrets }.to raise_error(ksm::OidcRequestError) { |e|
        expect(e.status_code).to eq(400)
        expect(e.message).to include('headers are too large')
        expect(e.cause).to be_a(ksm::NetworkError)
      }
    end

    it 'does not leak the token when the throttle retries run out' do
      token = fake_jwt('throttle')
      manager, server = oidc_client(oidc_token: token)
      6.times { server.throttled }
      error = nil
      expect { manager.get_secrets }.to raise_error(ksm::ThrottledError) { |e| error = e }
      expect(server.requests.length).to eq(6)
      expect(server.requests.map(&:token).uniq).to eq([token])
      expect_no_leak(token, error.message, log.string)
    end

    it 'keeps server errors of a key-pair configuration unchanged' do
      config = signature_config
      server = OidcFakeServer.new(config.get_bytes('appKey'))
      manager = attach(sm_class.new(config: config, logger: logger), server)
      server.plain(403, '{"error":"access_denied","message":"nope"}')
      expect { manager.get_secrets }.to raise_error(ksm::ServerError) { |e|
        expect(e).not_to be_a(ksm::OidcRequestError)
      }
    end
  end

  # ------------------------------------------------------------------ server key id

  describe 'server key id' do
    it 'keeps a rotated id in memory when an environment configuration cannot save it' do
      cfg, app_key = oidc_config
      cfg.each { |k, v| ENV["KSM_#{k.upcase}"] = v }
      storage = ksm::Storage::EnvironmentStorage.new
      expect(storage).to receive(:save_string).once.and_call_original # the rotation tries once
      manager, server = oidc_client(cfg, app_key, storage: storage, oidc_token: fake_jwt('env-ro'))
      server.key_rotation(15)
      server.records(2)

      manager.get_secrets
      manager.get_secrets
      expect(server.requests.map(&:public_key_id)).to eq(%w[7 15 15])
      expect(log.string.scan('keeps the id in memory').length).to eq(1)
    end

    it 'uses the default in memory for an unknown stored id, without writing' do
      cfg, app_key = oidc_config
      cfg['serverPublicKeyId'] = '99' # written by a newer SDK, say
      cfg.each { |k, v| ENV["KSM_#{k.upcase}"] = v }
      storage = ksm::Storage::EnvironmentStorage.new
      expect(storage).not_to receive(:save_string)
      manager, server = oidc_client(cfg, app_key, storage: storage, oidc_token: fake_jwt('unknown-id'))
      server.records
      manager.get_secrets
      expect(server.requests.first.public_key_id).to eq('7')
    end

    it 'does not write the default id or the hostname option to a federated configuration' do
      cfg, app_key = oidc_config
      cfg.each { |k, v| ENV["KSM_#{k.upcase}"] = v }
      storage = ksm::Storage::EnvironmentStorage.new
      expect(storage).not_to receive(:save_string)
      manager, server = oidc_client(cfg, app_key, storage: storage, hostname: 'other.example.invalid',
                                                  oidc_token: fake_jwt('no-writes'))
      server.records
      manager.get_secrets
      expect(manager.hostname).to eq('other.example.invalid')
    end

    it 'lets a changed stored id win over an id kept in memory' do
      cfg, app_key = oidc_config
      cfg.each { |k, v| ENV["KSM_#{k.upcase}"] = v }
      manager, server = oidc_client(cfg, app_key, storage: ksm::Storage::EnvironmentStorage.new,
                                                  oidc_token: fake_jwt('stored-wins'))
      server.key_rotation(15)
      server.records(2)
      manager.get_secrets
      ENV['KSM_SERVERPUBLICKEYID'] = '13' # the Secret is updated, say by an operator
      manager.get_secrets
      expect(server.requests.map(&:public_key_id)).to eq(%w[7 15 13])
    end

    it 'keeps a rotated id for concurrent callers and warns once' do
      cfg, app_key = oidc_config
      cfg.each { |k, v| ENV["KSM_#{k.upcase}"] = v }
      manager, server = oidc_client(cfg, app_key, storage: ksm::Storage::EnvironmentStorage.new,
                                                  oidc_token: fake_jwt('threads'))
      server.rule = lambda do |tk, rq|
        rq.public_key_id == '15' ? [200, server.encrypt_reply(server.records_reply, tk)] : [403, '{"error":"key","key_id":15}']
      end
      results = Array.new(8) { Thread.new { manager.get_secrets.length } }.map(&:value)
      expect(results).to all(eq(1))
      manager.get_secrets
      expect(server.requests.last.public_key_id).to eq('15')
      expect(log.string.scan('keeps the id in memory').length).to eq(1)
    end

    it 'keeps a rotated id in memory when a read-only config file cannot be saved' do
      skip_without_posix_permissions
      Dir.mktmpdir do |dir|
        cfg, app_key = oidc_config
        path = File.join(dir, 'ksm-config.json')
        File.write(path, JSON.generate(cfg))
        File.chmod(0o400, path)
        File.chmod(0o500, dir) # like a Secret volume: read-only
        before = File.binread(path)
        storage = ksm::Storage::FileStorage.new(path)
        expect(storage).to receive(:save_data).once.and_call_original # the rotation tries once
        manager, server = oidc_client(cfg, app_key, storage: storage, oidc_token: fake_jwt('ro'))
        server.key_rotation(15)
        server.records(2)
        manager.get_secrets
        manager.get_secrets
        expect(server.requests.map(&:public_key_id)).to eq(%w[7 15 15])
        expect(log.string.scan('keeps the id in memory').length).to eq(1)
        expect(log.string).not_to include(dir)
        expect(File.binread(path)).to eq(before)
      ensure
        File.chmod(0o700, dir)
      end
    end

    it 'saves a rotated id to a writable file config, keeping authType and adding no key material' do
      Dir.mktmpdir do |dir|
        cfg, app_key = oidc_config
        path = File.join(dir, 'ksm-config.json')
        File.write(path, JSON.generate(cfg))
        manager, server = oidc_client(cfg, app_key, storage: ksm::Storage::FileStorage.new(path),
                                                    oidc_token: fake_jwt('rw'))
        server.key_rotation(9)
        server.records
        manager.get_secrets
        saved = JSON.parse(File.read(path))
        expect(saved['authType']).to eq('oauth')
        expect(saved['serverPublicKeyId']).to eq('9')
        expect(saved.keys).not_to include('privateKey', 'clientKey', 'publicKey')
        expect(saved.keys.sort).to eq((cfg.keys + ['serverPublicKeyId']).sort)
      end
    end

    it 'keeps the server_public_key_id option in memory for a read-only federated config' do
      cfg, app_key = oidc_config
      with_read_only_config(cfg) do |path|
        before = File.binread(path)
        storage = ksm::Storage::FileStorage.new(path)
        expect(storage).not_to receive(:save_string)
        manager, server = oidc_client(cfg, app_key, storage: storage, server_public_key_id: 12,
                                                    oidc_token: fake_jwt('key-id-option'))
        server.records(2)
        manager.get_secrets
        manager.get_secrets
        expect(server.requests.map(&:public_key_id)).to eq(%w[12 12])
        expect(File.binread(path)).to eq(before)
      end
    end

    it 'keeps the server_public_key option in memory for a read-only federated config' do
      cfg, app_key = oidc_config
      custom_key = crypto.generate_ecc_keys[:public_key_str]
      with_read_only_config(cfg) do |path|
        before = File.binread(path)
        storage = ksm::Storage::FileStorage.new(path)
        expect(storage).not_to receive(:save_string)
        manager, server = oidc_client(cfg, app_key, storage: storage, server_public_key: custom_key,
                                                    server_public_key_id: '20', oidc_token: fake_jwt('key-option'))
        server.records
        manager.get_secrets
        expect(server.requests.first.public_key_id).to eq('20')
        # The key kept in memory is the custom key: the server rejecting it stops the request.
        server.key_rotation(9)
        expect { manager.get_secrets }.to raise_error(ksm::Error, /rejected the custom server public key/)
        expect(manager).to have_received(:generate_transmission_key).with('20', custom_key).twice
        expect(File.binread(path)).to eq(before)
      end
    end

    it 'lets a key rotation replace the server_public_key_id option' do
      cfg, app_key = oidc_config
      cfg.each { |k, v| ENV["KSM_#{k.upcase}"] = v }
      manager, server = oidc_client(cfg, app_key, storage: ksm::Storage::EnvironmentStorage.new,
                                                  server_public_key_id: '12', oidc_token: fake_jwt('option-rotates'))
      server.key_rotation(15)
      server.records(2)
      manager.get_secrets
      manager.get_secrets
      expect(server.requests.map(&:public_key_id)).to eq(%w[12 15 15])
    end

    it 'still writes the key options into a key-pair configuration' do
      config = signature_config
      custom_key = crypto.generate_ecc_keys[:public_key_str]
      sm_class.new(config: config, logger: logger, server_public_key: custom_key, server_public_key_id: '20')
      expect(config.get_string('serverPublicKey')).to eq(custom_key)
      expect(config.get_string('serverPublicKeyId')).to eq('20')
    end

    it 'caps key rotation retries for a federated configuration' do
      manager, server = oidc_client(oidc_token: fake_jwt('loop'))
      10.times { |i| server.key_rotation(11 + (i % 2)) }
      expect { manager.get_secrets }.to raise_error(ksm::Error, /rotation did not complete after 3 attempts/)
      expect(server.requests.length).to eq(4)
    end

    it 'caps key rotation retries for a key-pair configuration' do
      config = signature_config
      server = OidcFakeServer.new(config.get_bytes('appKey'))
      manager = attach(sm_class.new(config: config, logger: logger), server)
      10.times { |i| server.key_rotation(11 + (i % 2)) }
      expect { manager.get_secrets }.to raise_error(ksm::Error, /rotation did not complete after 3 attempts/)
      expect(server.requests.length).to eq(4)
      expect(server.requests.map(&:authorization)).to all(start_with('Signature '))
    end

    it 'still fails a key-pair configuration whose rotation cannot be saved' do
      config = signature_config
      server = OidcFakeServer.new(config.get_bytes('appKey'))
      manager = attach(sm_class.new(config: config, logger: logger), server)
      allow(config).to receive(:save_string).and_raise(ksm::Error, 'read-only')
      server.key_rotation(12)
      expect { manager.get_secrets }.to raise_error(ksm::Error, 'read-only')
    end
  end

  # ------------------------------------------------------------------ storages and config sources

  describe 'storages' do
    it 'keeps authType in InMemoryStorage from JSON, base64 and a hash' do
      cfg, = oidc_config
      [JSON.generate(cfg), Base64.strict_encode64(JSON.generate(cfg)), cfg].each do |source|
        storage = ksm::Storage::InMemoryStorage.new(source)
        storage.save_string('serverPublicKeyId', '9')
        expect(storage.get_string('authType')).to eq('oauth')
        expect(JSON.parse(storage.to_json)['authType']).to eq('oauth')
      end
    end

    it 'keeps authType in FileStorage on a rewrite' do
      Dir.mktmpdir do |dir|
        cfg, = oidc_config
        path = File.join(dir, 'c.json')
        File.write(path, JSON.generate(cfg))
        storage = ksm::Storage::FileStorage.new(path)
        storage.save_string('serverPublicKeyId', '9')
        expect(JSON.parse(File.read(path))['authType']).to eq('oauth')
        expect(ksm::Storage::FileStorage.new(path).get_string('authType')).to eq('oauth')
      end
    end

    it 'reads authType from EnvironmentStorage (KSM_AUTHTYPE)' do
      ENV['KSM_AUTHTYPE'] = 'oauth'
      expect(ksm::Storage::EnvironmentStorage.new.get_string(ksm::ConfigKeys::KEY_AUTH_TYPE)).to eq('oauth')
    end

    it 'keeps authType through CachingStorage' do
      cfg, app_key = oidc_config
      storage = ksm::Storage::CachingStorage.new(ksm::Storage::InMemoryStorage.new(cfg))
      manager, server = oidc_client(cfg, app_key, storage: storage, oidc_token: fake_jwt('caching-storage'))
      server.key_rotation(9)
      server.records
      manager.get_secrets
      expect(storage.get_string('authType')).to eq('oauth')
      expect(server.requests.last.token).not_to be_nil
    end

    it 'lists authType among the config keys' do
      expect(ksm::ConfigKeys::ALL_KEYS).to include('authType')
    end

    it 'loads a federated configuration from KSM_CONFIG' do
      cfg, app_key = oidc_config
      ENV['KSM_CONFIG'] = Base64.strict_encode64(JSON.generate(cfg))
      token = fake_jwt('ksm-config')
      server = OidcFakeServer.new(app_key)
      manager = attach(sm_class.new(oidc_token: token, logger: logger), server)
      expect(manager.oidc_config?).to be(true)
      server.records
      manager.get_secrets
      expect(server.requests.first.token).to eq(token)
    end

    it 'loads a federated configuration with from_config' do
      cfg, app_key = oidc_config
      token = fake_jwt('from-config')
      server = OidcFakeServer.new(app_key)
      manager = attach(ksm.from_config(Base64.strict_encode64(JSON.generate(cfg)), oidc_token: token, logger: logger),
                       server)
      server.records
      manager.get_secrets
      expect(server.requests.first.token).to eq(token)
    end
  end

  # ------------------------------------------------------------------ owner key

  describe 'missing appOwnerPublicKey' do
    it 'warns once; reads work, and a classic create raises an owner key error' do
      cfg, app_key = oidc_config(owner_key: false)
      manager, server = oidc_client(cfg, app_key, oidc_token: fake_jwt('no-owner'))
      expect(log.string.scan('has no appOwnerPublicKey').length).to eq(1)
      server.records
      expect(manager.get_secrets.length).to eq(1)
      expect(log.string.scan('has no appOwnerPublicKey').length).to eq(1)

      folder = ksm::Dto::KeeperFolder.new('folderUid' => 'OidcFolderUidAAAAAAAAA',
                                          'folderKey' => SecureRandom.random_bytes(32))
      expect do
        manager.create_secret_with_options(ksm::Dto::CreateOptions.new(folder_uid: folder.uid),
                                           { 'type' => 'login', 'title' => 'x', 'fields' => [] }, folders: [folder])
      end.to raise_error(ksm::Error, /owner key is missing/)
      expect(server.requests.length).to eq(1)
    end
  end

  # ------------------------------------------------------------------ logs

  it 'never logs the token at DEBUG level, from any source' do
    Dir.mktmpdir do |dir|
      tokens = [fake_jwt('log-option'), fake_jwt('log-provider'), fake_jwt('log-file'), fake_jwt('log-env')]
      File.write(File.join(dir, 'token'), tokens[2])
      [{ oidc_token: tokens[0] }, { oidc_token_provider: -> { tokens[1] } }].each do |options|
        manager, server = oidc_client(**options)
        server.records
        manager.get_secrets
      end
      ENV['KSM_OIDC_TOKEN_FILE'] = File.join(dir, 'token')
      oidc_client.then { |m, s| s.records && m.get_secrets }
      ENV.delete('KSM_OIDC_TOKEN_FILE')
      ENV['KSM_OIDC_TOKEN'] = tokens[3]
      oidc_client.then { |m, s| s.records && m.get_secrets }
      expect(log.string).to include('Payload fields')
      tokens.each { |t| expect_no_leak(t, log.string) }
      expect(log.string).not_to include(dir)
    end
  end

  it 'does not show the token option in inspect' do
    token = fake_jwt('inspect')
    manager, = oidc_client(oidc_token: token)
    expect(manager.inspect).not_to include(token.split('.')[1])
  end

  # Keeps the helpers above honest: the fake server must reject a bearer that the attempt's
  # transmission key does not open.
  it 'detects a bearer encrypted with another key' do
    cfg, app_key = oidc_config
    manager, server = oidc_client(cfg, app_key, oidc_token: fake_jwt('tamper'))
    allow(manager).to receive(:encrypt_and_sign_payload).and_wrap_original do |original, *args, **kw|
      original.call(*args, **kw).tap do |p|
        p.authorization = "EncryptedBearer #{utils.bytes_to_base64(crypto.encrypt_aes_gcm('x.y.z', SecureRandom.random_bytes(32)))}"
      end
    end
    server.records
    expect { manager.get_secrets }.to raise_error(StandardError)
    expect(server.requests).to be_empty
  end
end
