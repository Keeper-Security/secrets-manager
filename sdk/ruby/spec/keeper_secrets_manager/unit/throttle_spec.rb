require 'spec_helper'
require 'json'
require 'base64'
require 'securerandom'

# Throttle retry with exponential backoff (KSM-876 / KSM-883). Unit specs exercise the private
# helpers; e2e specs drive get_secrets through post_query with a custom_post_function returning
# HTTP 403 {"error":"throttled"} responses and a stubbed `sleep` so retries never actually wait.
RSpec.describe KeeperSecretsManager::Core::SecretsManager do
  let(:config) do
    KeeperSecretsManager::Storage::InMemoryStorage.new(
      'hostname' => 'mock.keepersecurity.com',
      'clientId' => 'mock-client-id',
      'privateKey' => Base64.strict_encode64(SecureRandom.random_bytes(32)),
      'appKey' => Base64.strict_encode64(SecureRandom.random_bytes(32)),
      'serverPublicKeyId' => '10'
    )
  end

  subject(:sm) { described_class.new(config: config) }

  def throttle_body(retry_after = nil)
    body = { 'error' => 'throttled', 'message' => 'throttled' }
    body['retry_after'] = retry_after unless retry_after.nil?
    body.to_json
  end

  def resp(status_code, data)
    KeeperSecretsManager::Dto::KSMHttpResponse.new(status_code: status_code, data: data)
  end

  describe '#throttle_delay' do
    it 'produces the exponential sequence with zero jitter' do
      allow(sm).to receive(:rand).and_return(0)
      expect([0, 1, 2, 3, 4].map { |a| sm.send(:throttle_delay, a, 0) }).to eq([11, 22, 44, 88, 176])
    end

    it 'honors retry_after over the exponential backoff' do
      allow(sm).to receive(:rand).and_return(0)
      expect(sm.send(:throttle_delay, 3, 7)).to eq(7)
    end

    it 'ignores a non-positive retry_after' do
      allow(sm).to receive(:rand).and_return(0)
      expect(sm.send(:throttle_delay, 0, 0)).to eq(11)
      expect(sm.send(:throttle_delay, 1, -5)).to eq(22)
    end

    it 'keeps the first delay within the one-sided 0..+25% jitter bounds' do
      allow(sm).to receive(:rand).and_return(0.0)
      expect(sm.send(:throttle_delay, 0, 0)).to be_within(0.001).of(11.0)  # floor: no jitter added
      allow(sm).to receive(:rand).and_return(0.25)
      expect(sm.send(:throttle_delay, 0, 0)).to be_within(0.001).of(13.75) # ceiling: +25%
    end

    it 'caps a large retry_after at 176 seconds before jitter' do
      allow(sm).to receive(:rand).and_return(0)
      expect(sm.send(:throttle_delay, 0, 500)).to eq(176)
      allow(sm).to receive(:rand).and_return(0.25)
      expect(sm.send(:throttle_delay, 0, 500)).to be_within(0.001).of(220.0)
    end

    it 'gives 220 seconds as the longest default wait' do
      allow(sm).to receive(:rand).and_return(0.25)
      expect(sm.send(:throttle_delay, 4, 0)).to be_within(0.001).of(220.0)
    end
  end

  describe '#parse_throttle' do
    it 'detects throttled (with/without retry_after) and clamps negatives' do
      expect(sm.send(:parse_throttle, resp(403, '{"error":"throttled"}'))).to eq(0)
      expect(sm.send(:parse_throttle, resp(403, '{"result_code":"throttled","retry_after":5}'))).to eq(5)
      expect(sm.send(:parse_throttle, resp(403, '{"error":"throttled","retry_after":"3"}'))).to eq(3)
      expect(sm.send(:parse_throttle, resp(403, '{"error":"throttled","retry_after":-2}'))).to eq(0)
    end

    it 'returns nil for non-throttle / non-JSON / empty bodies' do
      expect(sm.send(:parse_throttle, resp(403, '{"error":"key"}'))).to be_nil
      expect(sm.send(:parse_throttle, resp(502, 'not json'))).to be_nil
      expect(sm.send(:parse_throttle, resp(403, ''))).to be_nil
    end
  end

  describe 'throttle retry (e2e via get_secrets)' do
    def build_sm(&post_fn)
      manager = described_class.new(config: config, custom_post_function: post_fn)
      allow(manager).to receive(:sleep) # no real waiting
      manager
    end

    it 'retries then succeeds' do
      calls = 0
      manager = build_sm do |_url, transmission_key, _payload, _ssl|
        calls += 1
        if calls == 1
          resp(403, throttle_body)
        else
          data = KeeperSecretsManager::Crypto.encrypt_aes_gcm('{"records":[],"folders":[]}', transmission_key.key)
          resp(200, data)
        end
      end

      expect(manager.get_secrets).to eq([])
      expect(manager).to have_received(:sleep).once
      expect(calls).to eq(2)
    end

    it 'retries a 429 throttled response then succeeds' do
      calls = 0
      manager = build_sm do |_url, transmission_key, _payload, _ssl|
        calls += 1
        if calls == 1
          resp(429, throttle_body)
        else
          data = KeeperSecretsManager::Crypto.encrypt_aes_gcm('{"records":[],"folders":[]}', transmission_key.key)
          resp(200, data)
        end
      end

      expect(manager.get_secrets).to eq([])
      expect(manager).to have_received(:sleep).once
      expect(calls).to eq(2)
    end

    it 'raises ThrottledError after exhausting retries' do
      calls = 0
      manager = build_sm do |_url, _tk, _payload, _ssl|
        calls += 1
        # After 10 calls, answer with a non-throttle error, so a missing retry cap fails fast.
        calls > 10 ? resp(500, '{"error":"stop","message":"stop"}') : resp(403, throttle_body)
      end

      expect { manager.get_secrets }.to raise_error(KeeperSecretsManager::ThrottledError)
      expect(manager).to have_received(:sleep).exactly(5).times
      expect(calls).to eq(6) # 5 retries + the final throttled response
    end

    it 'raises ThrottledError after exhausting retries on 429' do
      calls = 0
      manager = build_sm do |_url, _tk, _payload, _ssl|
        calls += 1
        # After 10 calls, answer with a non-throttle error, so a missing retry cap fails fast.
        calls > 10 ? resp(500, '{"error":"stop","message":"stop"}') : resp(429, throttle_body)
      end

      expect { manager.get_secrets }.to raise_error(KeeperSecretsManager::ThrottledError)
      expect(manager).to have_received(:sleep).exactly(5).times
      expect(calls).to eq(6) # 5 retries + the final throttled response
    end

    it 'honors retry_after from the response body' do
      captured = []
      calls = 0
      manager = described_class.new(config: config, custom_post_function: lambda do |_url, _tk, _payload, _ssl|
        calls += 1
        next resp(500, '{"error":"stop","message":"stop"}') if calls > 10

        calls == 1 ? resp(403, throttle_body(3)) : resp(403, throttle_body)
      end)
      allow(manager).to receive(:sleep) { |seconds| captured << seconds }

      expect { manager.get_secrets }.to raise_error(KeeperSecretsManager::ThrottledError)
      # retry_after = 3s with one-sided 0..+25% jitter -> [3.0s, 3.75s]
      expect(captured.first).to be_between(3.0, 3.75)
    end

    it 'does not retry a non-throttle 403' do
      manager = build_sm { |_url, _tk, _payload, _ssl| resp(403, '{"error":"access_denied","message":"nope"}') }

      expect { manager.get_secrets }.to raise_error(KeeperSecretsManager::Error) do |e|
        expect(e).not_to be_a(KeeperSecretsManager::ThrottledError)
      end
      expect(manager).not_to have_received(:sleep)
    end

    it 'does not retry a non-throttle 429' do
      manager = build_sm { |_url, _tk, _payload, _ssl| resp(429, '{"error":"access_denied","message":"nope"}') }

      expect { manager.get_secrets }.to raise_error(KeeperSecretsManager::Error) do |e|
        expect(e).not_to be_a(KeeperSecretsManager::ThrottledError)
      end
      expect(manager).not_to have_received(:sleep)
    end

    it 'does not retry a 502 carrying a throttled body (403 gate)' do
      manager = build_sm { |_url, _tk, _payload, _ssl| resp(502, throttle_body) }

      expect { manager.get_secrets }.to raise_error(StandardError)
      expect(manager).not_to have_received(:sleep)
    end

    it 'caps each wait when every 429 reply asks for a large retry_after' do
      calls = 0
      captured = []
      manager = build_sm do |_url, _tk, _payload, _ssl|
        calls += 1
        # After 10 calls, answer with a non-throttle error, so a missing retry cap fails fast.
        calls > 10 ? resp(500, '{"error":"stop","message":"stop"}') : resp(429, throttle_body(500))
      end
      allow(manager).to receive(:sleep) { |seconds| captured << seconds }

      expect { manager.get_secrets }.to raise_error(KeeperSecretsManager::ThrottledError)
      expect(captured.length).to eq(5)
      captured.each { |seconds| expect(seconds).to be_between(176.0, 220.0) }
    end

    {
      'a JSON array' => '[]',
      'a JSON string' => '"throttled"',
      'JSON null' => 'null',
      'plain text' => 'too many requests',
      'empty' => '',
      'invalid JSON with NaN' => '{"error":"throttled","retry_after":NaN}'
    }.each do |label, body|
      it "does not retry a 429 whose body is #{label}" do
        calls = 0
        manager = build_sm do |_url, _tk, _payload, _ssl|
          calls += 1
          calls > 10 ? resp(500, '{"error":"stop","message":"stop"}') : resp(429, body)
        end

        expect { manager.get_secrets }.to raise_error(StandardError) do |e|
          expect(e).not_to be_a(KeeperSecretsManager::ThrottledError)
        end
        expect(manager).not_to have_received(:sleep)
        expect(calls).to eq(1)
      end
    end

    [401, 500].each do |status|
      it "does not retry a #{status} carrying a throttled body" do
        calls = 0
        manager = build_sm do |_url, _tk, _payload, _ssl|
          calls += 1
          calls > 10 ? resp(400, '{"error":"stop","message":"stop"}') : resp(status, throttle_body)
        end

        expect { manager.get_secrets }.to raise_error(StandardError)
        expect(manager).not_to have_received(:sleep)
        expect(calls).to eq(1)
      end
    end

    %w[NaN abc].each do |value|
      it "retries with the base wait when retry_after is the string #{value.inspect}" do
        calls = 0
        captured = []
        manager = build_sm do |_url, transmission_key, _payload, _ssl|
          calls += 1
          if calls == 1
            resp(429, throttle_body(value))
          else
            data = KeeperSecretsManager::Crypto.encrypt_aes_gcm('{"records":[],"folders":[]}', transmission_key.key)
            resp(200, data)
          end
        end
        allow(manager).to receive(:rand).and_return(0)
        allow(manager).to receive(:sleep) { |seconds| captured << seconds }

        expect(manager.get_secrets).to eq([])
        expect(calls).to eq(2)
        expect(captured).to eq([11])
      end
    end

    it 'shares one retry budget between 403 and 429 replies' do
      calls = 0
      manager = build_sm do |_url, _tk, _payload, _ssl|
        calls += 1
        next resp(500, '{"error":"stop","message":"stop"}') if calls > 10

        calls.odd? ? resp(403, throttle_body) : resp(429, throttle_body)
      end

      expect { manager.get_secrets }.to raise_error(KeeperSecretsManager::ThrottledError)
      expect(manager).to have_received(:sleep).exactly(5).times
      expect(calls).to eq(6)
    end

    it 'names the retry count in the ThrottledError message' do
      calls = 0
      manager = build_sm do |_url, _tk, _payload, _ssl|
        calls += 1
        calls > 10 ? resp(500, '{"error":"stop","message":"stop"}') : resp(429, throttle_body)
      end

      expect { manager.get_secrets }.to raise_error(
        KeeperSecretsManager::ThrottledError,
        'Request throttled by Keeper backend; exhausted 5 retries'
      )
    end
  end

  describe 'throttle retry budget and transport' do
    let(:empty_reply) { '{"records":[],"folders":[]}' }

    def budget_sm(&post_fn)
      manager = described_class.new(config: config, custom_post_function: post_fn)
      allow(manager).to receive(:sleep) # no real waiting
      allow(manager).to receive(:rand).and_return(0)
      manager
    end

    def ok_reply(transmission_key)
      resp(200, KeeperSecretsManager::Crypto.encrypt_aes_gcm(empty_reply, transmission_key.key))
    end

    # Builds an in-memory Net::HTTP response, so no socket is opened.
    def net_http_reply(klass, code, body)
      reply = klass.new('1.1', code, 'mock')
      reply.instance_variable_set(:@read, true)
      reply.instance_variable_set(:@body, body)
      reply
    end

    it 'does not reset the throttle count after a key rotation' do
      calls = 0
      manager = budget_sm do |_url, _tk, _payload, _ssl|
        calls += 1
        if calls > 15
          resp(500, '{"error":"stop","message":"stop"}')
        elsif calls == 3
          resp(401, '{"result_code":"key","key_id":"11"}')
        else
          resp(429, throttle_body)
        end
      end

      expect { manager.get_secrets }.to raise_error(KeeperSecretsManager::ThrottledError)
      expect(manager).to have_received(:sleep).exactly(5).times
      expect(calls).to eq(7) # 2 throttled, 1 key reply, then 4 throttled
      expect(config.get_string(KeeperSecretsManager::ConfigKeys::KEY_SERVER_PUBLIC_KEY_ID)).to eq('11')
    end

    it 'makes a new transmission key for each attempt' do
      keys = []
      manager = budget_sm do |_url, transmission_key, _payload, _ssl|
        keys << transmission_key.key
        keys.size < 3 ? resp(429, throttle_body) : ok_reply(transmission_key)
      end

      expect(manager.get_secrets).to eq([])
      expect(keys.size).to eq(3)
      expect(keys.uniq.size).to eq(3)
    end

    it 'gives each call a fresh retry budget' do
      calls = 0
      manager = budget_sm do |_url, transmission_key, _payload, _ssl|
        calls += 1
        if calls > 20
          resp(500, '{"error":"stop","message":"stop"}')
        elsif [6, 12].include?(calls)
          ok_reply(transmission_key)
        else
          resp(429, throttle_body)
        end
      end

      expect(manager.get_secrets).to eq([])
      expect(manager.get_secrets).to eq([])
      expect(manager).to have_received(:sleep).exactly(10).times
      expect(calls).to eq(12)
    end

    it 'copies the HTTP status in post_function and retries a 429' do
      manager = described_class.new(config: config)
      allow(manager).to receive(:sleep)
      allow(manager).to receive(:rand).and_return(0)

      results = []
      current_key = nil
      allow(manager).to receive(:post_function).and_wrap_original do |original, *args|
        current_key = args[1]
        result = original.call(*args)
        results << result
        result
      end

      http_calls = 0
      http = double('http').as_null_object
      allow(http).to receive(:request) do |_request|
        http_calls += 1
        if http_calls > 5
          net_http_reply(Net::HTTPInternalServerError, '500', '{"error":"stop","message":"stop"}')
        elsif http_calls == 1
          net_http_reply(Net::HTTPTooManyRequests, '429', throttle_body)
        else
          body = KeeperSecretsManager::Crypto.encrypt_aes_gcm(empty_reply, current_key.key)
          net_http_reply(Net::HTTPOK, '200', body)
        end
      end
      allow(manager).to receive(:create_http_client).and_return(http)

      expect(manager.get_secrets).to eq([])
      expect(results.map(&:status_code)).to eq([429, 200])
      expect(results.first).to be_a(KeeperSecretsManager::Dto::KSMHttpResponse)
      expect(results.first.data).to eq(throttle_body)
      expect(manager).to have_received(:sleep).once
    end

    it 'sends a throttled write through post_function and retries it' do
      custom_calls = 0
      manager = budget_sm do |_url, _tk, _payload, _ssl|
        custom_calls += 1
        resp(500, '{"error":"stop","message":"stop"}')
      end

      writes = 0
      allow(manager).to receive(:post_function) do |_url, _tk, _payload|
        writes += 1
        if writes > 5
          resp(500, '{"error":"stop","message":"stop"}')
        elsif writes == 1
          resp(429, throttle_body)
        else
          resp(200, '')
        end
      end

      expect(manager.send(:post_query, 'create_secret', { 'recordUid' => 'mock-uid' })).to eq('')
      expect(writes).to eq(2)
      expect(custom_calls).to eq(0)
      expect(manager).to have_received(:sleep).once
    end
  end
end
