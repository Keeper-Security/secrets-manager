# frozen_string_literal: true

require 'spec_helper'
require 'stringio'
require 'tmpdir'

RSpec.describe 'Disaster recovery cache requests' do
  let(:crypto) { KeeperSecretsManager::Crypto }
  let(:cache) { KeeperSecretsManager::Cache }
  let(:transport) { KeeperSecretsManager::CachingPostFunction }
  let(:app_key) { crypto.generate_encryption_key_bytes }
  let(:private_key) { OpenSSL::PKey::EC.generate('prime256v1').private_to_der }
  let(:network_error) { KeeperSecretsManager::NetworkError.new('Connection failed') }
  let(:record_uid) { 'record1_____________AA' }
  let(:other_record_uid) { 'record2_____________AA' }
  let(:folder_uid) { 'folder1_____________AA' }
  let(:client_id) { 'test-client-one' }
  let(:hostname) { 'test.keepersecurity.com' }
  let(:log) { StringIO.new }
  let(:manager) { build_manager }

  around do |example|
    Dir.mktmpdir do |dir|
      @cache_file = File.join(dir, 'ksm_cache.bin')
      example.run
    end
  end

  before do
    allow(cache).to receive(:cache_file_path).and_return(@cache_file)
    allow(transport).to receive(:make_http_request) do |_url, transmission_key, _payload, _verify_ssl_certs|
      record = nsf_encrypted_record(record_uid, 'Cached record', app_key)
      data = crypto.encrypt_aes_gcm(JSON.generate('records' => [record]), transmission_key.key)
      KeeperSecretsManager::Dto::KSMHttpResponse.new(status_code: 200, data: data)
    end
  end

  def build_manager(client: client_id, server: hostname)
    config = KeeperSecretsManager::Storage::InMemoryStorage.new(
      'hostname' => server,
      'clientId' => client,
      'privateKey' => Base64.strict_encode64(private_key),
      'appKey' => Base64.strict_encode64(app_key),
      'serverPublicKeyId' => '10'
    )
    KeeperSecretsManager.new(
      config: config,
      custom_post_function: transport,
      logger: Logger.new(log),
      log_level: Logger::DEBUG
    )
  end

  def prime_cache
    expect(manager.get_secrets(record_uid).map(&:uid)).to eq([record_uid])
    expect(cache.cache_exists?).to be true
  end

  def disconnect
    allow(transport).to receive(:make_http_request).and_raise(network_error)
  end

  def use_http_client
    allow(transport).to receive(:make_http_request).and_call_original
    http = instance_double(Net::HTTP)
    allow(Net::HTTP).to receive(:new).and_return(http)
    %i[use_ssl= verify_mode= cert_store=].each { |method| allow(http).to receive(method) }
    http
  end

  def expect_network_error
    expect { yield }.to raise_error(KeeperSecretsManager::NetworkError) do |error|
      expect(error).to equal(network_error)
    end
  end

  it 'uses the cache for the same request from a new SDK instance' do
    prime_cache
    allow(use_http_client).to receive(:request).and_raise(Errno::ECONNREFUSED)

    expect(build_manager.get_secrets(record_uid).map(&:uid)).to eq([record_uid])
  end

  it 'does not store request identifiers in the cache file' do
    prime_cache

    expect(File.binread(@cache_file)).not_to include(record_uid, client_id, hostname)
  end

  it 'does not log request identifiers' do
    prime_cache
    disconnect

    expect(manager.get_secrets(record_uid).map(&:uid)).to eq([record_uid])
    expect(log.string).not_to include(record_uid, client_id, hostname)
  end

  it 'does not use a cache entry for a different record filter' do
    prime_cache
    disconnect

    expect_network_error { manager.get_secrets(other_record_uid) }
    expect_network_error { manager.get_secrets }
  end

  it 'does not use a cache entry for a different folder filter' do
    prime_cache
    disconnect
    options = KeeperSecretsManager::Dto::QueryOptions.new(records: [record_uid], folders: [folder_uid])

    expect_network_error { manager.get_secrets_with_options(options) }
  end

  it 'does not use a cache entry for a different request_links value' do
    prime_cache
    disconnect

    expect_network_error { manager.get_secrets(record_uid, request_links: true) }
  end

  it 'does not use a cache entry for a different server' do
    prime_cache
    disconnect

    expect_network_error { build_manager(server: 'other.keepersecurity.com').get_secrets(record_uid) }
  end

  it 'does not use a cache entry for a different client with the same application key' do
    prime_cache
    disconnect

    expect_network_error { build_manager(client: 'test-client-two').get_secrets(record_uid) }
  end

  it 'does not use the cache when the server returns an HTTP error' do
    prime_cache
    response = KeeperSecretsManager::Dto::KSMHttpResponse.new(status_code: 403, data: '{"error":"access_violation"}')
    allow(transport).to receive(:make_http_request).and_return(response)

    expect(cache).not_to receive(:get_cached_data)
    expect { manager.get_secrets(record_uid) }.to raise_error(KeeperSecretsManager::AccessViolationError)
  end

  it 'does not use the cache when the HTTP client raises a programming error' do
    prime_cache
    error = NoMethodError.new('Unexpected HTTP client error')
    allow(use_http_client).to receive(:request).and_raise(error)

    expect(cache).not_to receive(:get_cached_data)
    expect { manager.get_secrets(record_uid) }.to raise_error(NoMethodError) { |raised| expect(raised).to equal(error) }
  end

  [OpenSSL::SSL::SSLError, Net::HTTPBadResponse].each do |error_type|
    it "does not use the cache on a #{error_type}" do
      prime_cache
      error = error_type.new('Invalid reply')
      allow(use_http_client).to receive(:request).and_raise(error)

      expect(cache).not_to receive(:get_cached_data)
      expect { manager.get_secrets(record_uid) }.to raise_error(KeeperSecretsManager::NetworkError) do |raised|
        expect(raised.cause).to equal(error)
      end
    end
  end

  # Net::HTTP raises these errors when a proxy answers the tunnel request with an error.
  def proxy_tunnel_error(error_type, reply_type, code)
    error_type.new("#{code} \"Proxy reply\"", reply_type.new('1.1', code, 'Proxy reply'))
  end

  [
    [Net::HTTPBadGateway, '502'],
    [Net::HTTPServiceUnavailable, '503'],
    [Net::HTTPGatewayTimeout, '504']
  ].each do |reply_type, code|
    it "uses the cache when a proxy answers the tunnel request with #{code}" do
      prime_cache
      error = proxy_tunnel_error(Net::HTTPFatalError, reply_type, code)
      allow(use_http_client).to receive(:request).and_raise(error)

      expect(build_manager.get_secrets(record_uid).map(&:uid)).to eq([record_uid])
    end
  end

  [
    [Net::HTTPClientException, Net::HTTPProxyAuthenticationRequired, '407'],
    [Net::HTTPClientException, Net::HTTPForbidden, '403'],
    [Net::HTTPFatalError, Net::HTTPInternalServerError, '500'],
    [Net::HTTPFatalError, Net::HTTPNotImplemented, '501'],
    [Net::HTTPFatalError, Net::HTTPNetworkAuthenticationRequired, '511']
  ].each do |error_type, reply_type, code|
    it "does not use the cache when a proxy answers the tunnel request with #{code}" do
      prime_cache
      error = proxy_tunnel_error(error_type, reply_type, code)
      allow(use_http_client).to receive(:request).and_raise(error)

      expect(cache).not_to receive(:get_cached_data)
      expect { manager.get_secrets(record_uid) }.to raise_error(KeeperSecretsManager::NetworkError) do |raised|
        expect(raised.status_code).to be_nil
        expect(raised.cause).to equal(error)
      end
    end
  end

  it 'does not use the cache when the server answers with 502' do
    prime_cache
    reply = Net::HTTPBadGateway.new('1.1', '502', 'Bad Gateway')
    allow(reply).to receive(:body).and_return('Bad Gateway')
    allow(use_http_client).to receive(:request) do |_request, &receive_reply|
      receive_reply.call(reply)
      reply
    end

    expect(cache).not_to receive(:get_cached_data)
    expect { manager.get_secrets(record_uid) }.to raise_error(KeeperSecretsManager::NetworkError) do |error|
      expect(error.status_code).to eq(502)
    end
  end

  it 'does not use the cache for a gateway error after the server sends a status' do
    prime_cache
    allow(use_http_client).to receive(:request) do |_request, &receive_reply|
      reply = Net::HTTPBadGateway.new('1.1', '502', 'Bad Gateway')
      receive_reply.call(reply)
      raise proxy_tunnel_error(Net::HTTPFatalError, Net::HTTPBadGateway, '502')
    end

    expect(cache).not_to receive(:get_cached_data)
    expect { manager.get_secrets(record_uid) }.to raise_error(KeeperSecretsManager::NetworkError) do |error|
      expect(error.status_code).to eq(502)
    end
  end

  it 'does not use the cache when the reply body times out' do
    prime_cache
    allow(use_http_client).to receive(:request) do |_request, &receive_reply|
      receive_reply.call(Net::HTTPForbidden.new('1.1', '403', 'Forbidden'))
      raise Net::ReadTimeout
    end

    expect(cache).not_to receive(:get_cached_data)
    expect { manager.get_secrets(record_uid) }.to raise_error(KeeperSecretsManager::NetworkError) do |error|
      expect(error.status_code).to eq(403)
    end
  end
end
