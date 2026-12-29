# Ruby SDK Test Suite

This directory contains comprehensive tests for the Keeper Secrets Manager Ruby SDK.

## Test Organization

The Ruby SDK has two parallel test systems:

### 1. RSpec Tests (spec/) - **Automated CI/CD Testing**
Fast, repeatable tests that run on every commit

### 2. Manual Test Scripts (test/integration/) - **Developer Tools**
Interactive scripts for manual testing, debugging, and demonstration

## Windows disk cache checks

The "Test Ruby SDK on Windows" job in `.github/workflows/test.ruby.yml` runs on native Windows with Ruby 3.3, 3.4, and 4.0.
It uses the six cache spec files in `spec/keeper_secrets_manager/unit/`: `cache_spec.rb`, `cache_request_matching_spec.rb`, `windows_security_spec.rb`, `windows_cache_store_spec.rb`, `windows_native_spec.rb`, and `windows_cache_native_spec.rb`.

The job:

1. Checks that the `fiddle` gem loads without Bundler and is 64-bit.
2. Runs the six cache spec files from the source tree with Bundler, as the elevated runner account. This run leaves out the POSIX-only examples. It sets `KSM_REQUIRE_WINDOWS_CACHE=1`. With this variable, a Windows example that cannot run fails. It does not skip. A failure or a pending example fails the job.
3. Builds the gem and installs it.
4. Runs `test/windows/run_cache_scenarios.ps1`. This script runs `test/windows/cache_scenarios.rb` with the installed gem, without Bundler, as different Windows accounts. Each step must print its PASS line. The script runs these checks:
   - The runner account and a new standard user A each fill the cache in one process. Then a new process of the same account reads the cache during an outage. The steps also check the owner and the DACL of the cache folder and the cache file.
   - A second new standard user B cannot read, change, replace, or remove the cache of user A.
   - As user A, other steps change the cache folder or the cache file. The SDK must not use a changed folder or file.
   - While a folder change is in place, an online request must work, and the SDK must not change the cache.
   - A step sets `KSM_CACHE_DIR`. Then the SDK must not use the disk cache. Online requests must still work.
   - A scheduled task and a Windows service log on as user A. Each one reads the cache during an outage.
   - LocalSystem, LocalService, and NetworkService must get no disk cache. Their online requests must still work.
   - User A runs the six cache spec files with the installed gem and without Bundler. This run also sets `KSM_REQUIRE_WINDOWS_CACHE=1`. It leaves out the POSIX-only examples and the examples that need an elevated administrator. It must have no failures and no pending examples.
5. Checks Bundler setups with the installed gem, with and without `fiddle` in the Gemfile.

The RubyGems publish workflow, `.github/workflows/publish.rubygems.ruby.sdk.yml`, runs this job on the release commit. Its publish job waits for this job.
Do not release the gem unless this job passes for the release commit. A missing or skipped Windows check is not a pass.

`run_cache_scenarios.ps1` changes the computer. It creates local users, scheduled tasks, and a Windows service. It gives user A the right to log on as a service. It also installs gems into the Ruby folder and changes folder permissions. Run it only on a disposable computer, such as a GitHub runner.

## Running Tests

### Quick Start (Recommended)

```bash
# Install dependencies
bundle install

# Run all automated tests (unit + integration)
bundle exec rspec                    # 282 examples, ~3 seconds

# Run offline mock test (no config.base64 needed)
export KEEPER_MOCK_MODE=true
bundle exec ruby -I lib test/integration/test_offline_mock.rb
```

### RSpec Tests (Automated)

```bash
# Run all RSpec tests (unit + integration)
bundle exec rspec                    # 282 examples

# Run only unit tests
bundle exec rspec spec/keeper_secrets_manager/unit      # 191 examples

# Run only integration tests
bundle exec rspec spec/keeper_secrets_manager/integration   # 91 examples

# Run specific test file
bundle exec rspec spec/keeper_secrets_manager/integration/totp_spec.rb
```

### Manual Integration Tests (Developer Tools)

```bash
# Offline testing (no config.base64 required)
export KEEPER_MOCK_MODE=true
bundle exec ruby -I lib test/integration/test_offline_mock.rb

# Online testing (requires config.base64)
ruby -I lib test/integration/full_crud_test.rb
ruby -I lib test/integration/test_totp.rb
ruby -I lib test/integration/test_file_operations.rb

# Multi-version testing
ruby test/integration/docker_multi_version_test.rb
```

## Mock Testing

The SDK now supports comprehensive offline testing with proper AES-256-GCM encryption:

### RSpec Tests (Always Mock)
```bash
# RSpec tests use mock data by default (no config.base64 needed)
bundle exec rspec                     # All 282 examples run in mock mode
```

### Manual Integration Tests
```bash
# Offline mode (no config.base64 required)
export KEEPER_MOCK_MODE=true
bundle exec ruby -I lib test/integration/test_offline_mock.rb

# Online mode (requires config.base64)
ruby -I lib test/integration/full_crud_test.rb
ruby -I lib test/integration/test_totp.rb
```
