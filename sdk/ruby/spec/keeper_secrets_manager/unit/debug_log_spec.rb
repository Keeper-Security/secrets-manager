# frozen_string_literal: true

require 'spec_helper'
require 'base64'
require 'logger'
require 'openssl'
require 'securerandom'
require 'stringio'

# DEBUG lines for a request must not show keys, header values or payload values
RSpec.describe KeeperSecretsManager::Core::SecretsManager do
  let(:utils) { KeeperSecretsManager::Utils }
  let(:log) { StringIO.new }
  let(:config) do
    KeeperSecretsManager::Storage::InMemoryStorage.new({
      'hostname' => 'keepersecurity.com',
      'clientId' => Base64.strict_encode64('test-client'),
      'appKey' => Base64.strict_encode64(SecureRandom.random_bytes(32)),
      'privateKey' => Base64.strict_encode64(OpenSSL::PKey::EC.generate('prime256v1').private_to_der)
    })
  end
  let(:manager) { described_class.new(config: config, logger: Logger.new(log), log_level: Logger::DEBUG) }
  let(:marker) { Base64.strict_encode64(SecureRandom.random_bytes(24)) }
  let(:payload) { { 'recordUid' => 'RecUidAAAAAAAAAAAAAAAA', 'recordKey' => marker } }

  # Send one request through the real key, payload and post functions, with the network stubbed
  def run_request
    tk = manager.send(:generate_transmission_key, '10', nil)
    encrypted = manager.send(:encrypt_and_sign_payload, config, tk, payload)
    response = double('response', code: '200', body: 'ok')
    allow(manager).to receive(:create_http_client).and_return(double('http', request: response))
    allow(manager).to receive(:configure_http_ssl)
    manager.send(:post_function, 'https://keepersecurity.com/api/rest/sm/v1/get_secret', tk, encrypted)
    [tk, encrypted]
  end

  it 'logs the request lines with lengths and field names' do
    tk, = run_request
    header_length = utils.bytes_to_base64(tk.encrypted_key).length
    expect(log.string).to include("TransmissionKey header length: #{header_length} base64 characters")
    expect(log.string).to include('Payload fields: recordUid, recordKey (')
  end

  it 'does not log the transmission key or the header values' do
    tk, encrypted = run_request
    expect(log.string).not_to include(utils.bytes_to_base64(tk.key)[0, 8])
    expect(log.string).not_to include(utils.bytes_to_base64(tk.encrypted_key)[1, 16])
    expect(log.string).not_to include(utils.bytes_to_base64(encrypted.signature)[8, 16])
  end

  it 'does not log the server public key' do
    run_request
    expect(log.string).not_to include(KeeperSecretsManager::KeeperGlobals::KEEPER_PUBLIC_KEYS['10'][0, 16])
  end

  it 'does not log payload values' do
    run_request
    expect(log.string).not_to include(marker[0, 16])
  end
end
