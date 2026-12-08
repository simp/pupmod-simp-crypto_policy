# frozen_string_literal: true

require 'spec_helper'

describe 'crypto_policy' do
  on_supported_os.each do |os, os_facts|
    context 'with required facts' do
      let(:fips_enabled) { false }
      let(:global_policy_applied) { true }
      let(:facts) do
        os_facts.merge(
          crypto_policy_state: {
            'global_policy'             => 'DEFAULT',
            'global_policy_applied'     => global_policy_applied,
            'global_policies_available' => ['DEFAULT', 'FIPS', 'LEGACY', 'FUTURE', 'NONE'],
            'sub_policies_available'    => ['AD-SUPPORT', 'ECDHE-ONLY', 'NO-CAMELLIA', 'NO-SHA1', 'OSPP'],
          },
          fips_enabled: fips_enabled,
        )
      end

      context "on #{os}" do
        it { is_expected.to compile.with_all_deps }
        it { is_expected.to create_class('crypto_policy') }
        it { is_expected.to create_class('crypto_policy::update') }
        it { is_expected.to create_class('crypto_policy::install').that_comes_before('Class[crypto_policy::update]') }
        it {
          is_expected.to create_file('/etc/crypto-policies/config').with_content(
              <<~CONTENT,
                DEFAULT
              CONTENT
            ).that_notifies('Class[crypto_policy::update]')
        }

        it { is_expected.to create_exec('update global crypto policy').with_refreshonly(true).without_unless }

        context 'when the configured policy is not applied' do
          let(:global_policy_applied) { false }

          it { is_expected.to compile.with_all_deps }

          it {
            is_expected.to create_exec('update global crypto policy').with(
              command: '/usr/bin/update-crypto-policies --set DEFAULT',
              refreshonly: false,
              unless: '/usr/bin/update-crypto-policies --no-reload --is-applied',
            )
          }
        end

        context 'when the crypto_policy_state fact does not report whether the policy is applied' do
          let(:facts) do
            os_facts.merge(
              crypto_policy_state: {
                'global_policy'             => 'DEFAULT',
                'global_policies_available' => ['DEFAULT', 'FIPS', 'LEGACY', 'FUTURE', 'NONE'],
                'sub_policies_available'    => ['AD-SUPPORT', 'ECDHE-ONLY', 'NO-CAMELLIA', 'NO-SHA1', 'OSPP'],
              },
              fips_enabled: fips_enabled,
            )
          end

          it { is_expected.to compile.with_all_deps }
          it { is_expected.to create_exec('update global crypto policy').with_refreshonly(true).without_unless }
        end

        context 'when not managing the installation' do
          let(:params) { { manage_installation: false } }

          it { is_expected.to compile.with_all_deps }
          it { is_expected.to create_class('crypto_policy::update') }
          it { is_expected.not_to create_class('crypto_policy::install') }
        end

        context 'with ensure set to DEFAULT' do
          let(:params) do
            {
              ensure: 'DEFAULT',
            }
          end

          it { is_expected.to compile.with_all_deps }

          it {
            is_expected.to create_file('/etc/crypto-policies/config').with_content(
              <<~CONTENT,
                DEFAULT
              CONTENT
            ).that_notifies('Class[crypto_policy::update]')
          }

          it { is_expected.to create_exec('update global crypto policy') }
        end

        context 'with ensure set to DEFAULT:NO-SHA1:OSPP' do
          let(:params) do
            {
              ensure: 'DEFAULT:NO-SHA1:OSPP',
            }
          end

          it { is_expected.to compile.with_all_deps }

          it {
            is_expected.to create_file('/etc/crypto-policies/config').with_content(
              <<~CONTENT,
                DEFAULT:NO-SHA1:OSPP
              CONTENT
            ).that_notifies('Class[crypto_policy::update]')
          }

          it { is_expected.to create_exec('update global crypto policy') }
        end

        context 'with ensure set to DEFAULT:NO-SHA1' do
          let(:params) do
            {
              ensure: 'DEFAULT:NO-SHA1',
            }
          end

          it { is_expected.to compile.with_all_deps }

          it {
            is_expected.to create_file('/etc/crypto-policies/config').with_content(
              <<~CONTENT,
                DEFAULT:NO-SHA1
              CONTENT
            ).that_notifies('Class[crypto_policy::update]')
          }

          it { is_expected.to create_exec('update global crypto policy') }
        end

        context 'with additional subpolicies' do
          let(:params) do
            {
              ensure: 'DEFAULT',
              subpolicies: ['NO-SHA1', 'OSPP'],
            }
          end

          it { is_expected.to compile.with_all_deps }

          it {
            is_expected.to create_file('/etc/crypto-policies/config').with_content(
              <<~CONTENT,
                DEFAULT:NO-SHA1:OSPP
              CONTENT
            ).that_notifies('Class[crypto_policy::update]')
          }
        end

        context 'with a custom subpolicy' do
          let(:params) do
            {
              ensure: 'DEFAULT',
              custom_subpolicies: {
                'TEST_SUBPOLICY' => {
                  'content' => <<~CONTENT,
                    cipher@SSH = -3DES-CBC -AES-128-CBC -AES-192-CBC -AES-256-CBC -CHACHA20-POLY1305
                  CONTENT
                },
              },
            }
          end

          it { is_expected.to compile.with_all_deps }

          it {
            is_expected.to create_file('/etc/crypto-policies/config').with_content(
              <<~CONTENT,
                DEFAULT:TEST_SUBPOLICY
              CONTENT
            ).that_notifies('Class[crypto_policy::update]')
          }

          it {
            is_expected.to create_file('/usr/share/crypto-policies/policies/modules/TEST_SUBPOLICY.pmod').with_content(
              <<~CONTENT,
                cipher@SSH = -3DES-CBC -AES-128-CBC -AES-192-CBC -AES-256-CBC -CHACHA20-POLY1305
              CONTENT
            )
          }
        end

        context 'with a custom subpolicy that specifies an absent subpolicy' do
          let(:params) do
            {
              ensure: 'DEFAULT',
              custom_subpolicies: {
                'TEST_SUBPOLICY' => {
                  'content' => <<~CONTENT,
                    cipher@SSH = -3DES-CBC -AES-128-CBC -AES-192-CBC -AES-256-CBC -CHACHA20-POLY1305
                  CONTENT
                },
                'ABSENT_SUBPOLICY' => {
                  'ensure' => 'absent',
                },
              },
            }
          end

          it { is_expected.to compile.with_all_deps }

          it {
            is_expected.to create_file('/etc/crypto-policies/config').with_content(
              <<~CONTENT,
                DEFAULT:TEST_SUBPOLICY
              CONTENT
            ).that_notifies('Class[crypto_policy::update]')
          }

          it {
            is_expected.to create_file('/usr/share/crypto-policies/policies/modules/TEST_SUBPOLICY.pmod').with_content(
              <<~CONTENT,
                cipher@SSH = -3DES-CBC -AES-128-CBC -AES-192-CBC -AES-256-CBC -CHACHA20-POLY1305
              CONTENT
            )
          }

          it {
            is_expected.to create_file('/usr/share/crypto-policies/policies/modules/ABSENT_SUBPOLICY.pmod').with_ensure('absent')
          }
        end

        context 'with multiple custom subpolicies' do
          let(:params) do
            {
              ensure: 'DEFAULT',
              custom_subpolicies: {
                'TEST_SUBPOLICY1' => {
                  'content' => <<~CONTENT,
                    cipher@SSH = -3DES-CBC -AES-128-CBC -AES-192-CBC -AES-256-CBC -CHACHA20-POLY1305
                  CONTENT
                },
                'TEST_SUBPOLICY2' => {
                  'content' => <<~CONTENT,
                    mac@SSH = -HMAC-MD5* -UMAC-64* -UMAC-128*
                  CONTENT
                },
              },
            }
          end

          it { is_expected.to compile.with_all_deps }

          it {
            is_expected.to create_file('/etc/crypto-policies/config').with_content(
              <<~CONTENT,
                DEFAULT:TEST_SUBPOLICY1:TEST_SUBPOLICY2
              CONTENT
            ).that_notifies('Class[crypto_policy::update]')
          }

          it {
            is_expected.to create_file('/usr/share/crypto-policies/policies/modules/TEST_SUBPOLICY1.pmod').with_content(
              <<~CONTENT,
                cipher@SSH = -3DES-CBC -AES-128-CBC -AES-192-CBC -AES-256-CBC -CHACHA20-POLY1305
              CONTENT
            )
          }

          it {
            is_expected.to create_file('/usr/share/crypto-policies/policies/modules/TEST_SUBPOLICY2.pmod').with_content(
              <<~CONTENT,
                mac@SSH = -HMAC-MD5* -UMAC-64* -UMAC-128*
              CONTENT
            )
          }
        end

        context 'with a custom subpolicy and additional subpolicies' do
          let(:params) do
            {
              ensure: 'DEFAULT',
              subpolicies: ['NO-SHA1'],
              custom_subpolicies: {
                'TEST_SUBPOLICY' => {
                  'content' => <<~CONTENT,
                    hash = -SHA1
                    sign = -*-SHA1
                    sha1_in_certs = 0
                  CONTENT
                },
              },
            }
          end

          it { is_expected.to compile.with_all_deps }

          it {
            is_expected.to create_file('/etc/crypto-policies/config').with_content(
              <<~CONTENT,
                DEFAULT:NO-SHA1:TEST_SUBPOLICY
              CONTENT
            ).that_notifies('Class[crypto_policy::update]')
          }
        end

        context 'with a custom subpolicy and no content' do
          let(:params) do
            {
              ensure: 'DEFAULT',
              subpolicies: ['NO-SHA1'],
              custom_subpolicies: {
                'TEST_SUBPOLICY' => {
                  'ensure' => true,
                },
              },
            }
          end

          it { is_expected.not_to compile }
        end

        context 'with ensure set to non-existent global policy' do
          let(:params) do
            {
              ensure: 'FAKE',
            }
          end

          it { is_expected.not_to compile }
        end

        context 'with ensure set to non-existent subpolicy' do
          let(:params) do
            {
              ensure: 'DEFAULT:FAKE',
            }
          end

          it { is_expected.not_to compile }
        end

        context 'with ensure set to real and non-existent subpolicy' do
          let(:params) do
            {
              ensure: 'DEFAULT:NO-SHA1:FAKE',
            }
          end

          it { is_expected.not_to compile }
        end

        context 'with validation disabled' do
          context 'with ensure set to a non-existent global policy' do
            let(:params) do
              {
                ensure: 'FAKE',
                validate_policy: false,
              }
            end

            it { is_expected.to compile.with_all_deps }

            it {
              is_expected.to create_file('/etc/crypto-policies/config').with_content(
                <<~CONTENT,
                  FAKE
                CONTENT
              ).that_notifies('Class[crypto_policy::update]')
            }

            it { is_expected.to create_exec('update global crypto policy') }
          end

          context 'with ensure set to a non-existent subpolicy' do
            let(:params) do
              {
                ensure: 'DEFAULT:FAKE',
                validate_policy: false,
              }
            end

            it { is_expected.to compile.with_all_deps }

            it {
              is_expected.to create_file('/etc/crypto-policies/config').with_content(
                <<~CONTENT,
                  DEFAULT:FAKE
                CONTENT
              ).that_notifies('Class[crypto_policy::update]')
            }
          end

          context 'with a valid policy' do
            let(:params) do
              {
                ensure: 'DEFAULT:NO-SHA1',
                validate_policy: false,
              }
            end

            it { is_expected.to compile.with_all_deps }

            it {
              is_expected.to create_file('/etc/crypto-policies/config').with_content(
                <<~CONTENT,
                  DEFAULT:NO-SHA1
                CONTENT
              ).that_notifies('Class[crypto_policy::update]')
            }
          end
        end

        context 'with the system in FIPS mode' do
          let(:fips_enabled) { true }

          it {
            is_expected.to create_file('/etc/crypto-policies/config').with_content(
              <<~CONTENT,
                FIPS
              CONTENT
            ).that_notifies('Class[crypto_policy::update]')
          }

          it { is_expected.to create_exec('update global crypto policy') }

          context 'with forced override' do
            let(:fips_enabled) { true }

            let(:params) do
              {
                ensure: 'DEFAULT',
                force_fips_override: true,
              }
            end

            it {
              is_expected.to create_file('/etc/crypto-policies/config').with_content(
                <<~CONTENT,
                  DEFAULT
                CONTENT
              ).that_notifies('Class[crypto_policy::update]')
            }
          end
        end
      end
    end

    context "on #{os} without required facts" do
      let(:facts) { os_facts.reject { |k, _v| k == :crypto_policy_state } }
      let(:params) { { ensure: 'DEFAULT' } }

      it { is_expected.to compile.with_all_deps }
    end
  end
  context 'FIPS hosts and post-quantum algorithms' do
    let(:os_facts) { on_supported_os.values.first }
    let(:fips_enabled) { false }
    let(:global_policy) { 'DEFAULT' }
    let(:sub_policies_available) { ['AD-SUPPORT', 'OSPP'] }
    let(:facts) do
      os_facts.merge(
        crypto_policy_state: {
          'global_policy'             => global_policy,
          'global_policy_applied'     => true,
          'global_policies_available' => ['DEFAULT', 'FIPS', 'LEGACY', 'FUTURE'],
          'sub_policies_available'    => sub_policies_available,
        },
        fips_enabled: fips_enabled,
      )
    end

    def expect_policy(policy)
      is_expected.to compile.with_all_deps
      is_expected.to create_file('/etc/crypto-policies/config').with_content("#{policy}\n")
      is_expected.to create_exec('update global crypto policy').with_command("/usr/bin/update-crypto-policies --set #{policy}")
    end

    context 'on a FIPS host' do
      let(:fips_enabled) { true }

      context 'whose current policy is not FIPS-based' do
        it { expect_policy('FIPS') }
      end

      context 'whose current policy is FIPS with a sub-policy' do
        let(:global_policy) { 'FIPS:OSPP' }

        it('keeps it') { expect_policy('FIPS:OSPP') }
      end

      context 'with sub-policies in ensure' do
        let(:params) { { ensure: 'DEFAULT:OSPP' } }

        it('keeps them on the FIPS base policy') { expect_policy('FIPS:OSPP') }
      end

      context 'with sub-policies in subpolicies' do
        let(:params) { { ensure: 'FIPS', subpolicies: ['AD-SUPPORT'] } }

        it { expect_policy('FIPS:AD-SUPPORT') }
      end

      context 'with force_fips_override' do
        let(:params) { { ensure: 'DEFAULT:OSPP', force_fips_override: true } }

        it { expect_policy('DEFAULT:OSPP') }
      end

      context 'with an unknown sub-policy' do
        let(:params) { { ensure: 'FIPS', subpolicies: ['BOGUS'] } }

        it { is_expected.to compile.and_raise_error(%r{unknown sub_policies \(BOGUS\)}) }
      end
    end

    context 'on a release where PQ is opt-in (EL9)' do
      let(:sub_policies_available) { ['AD-SUPPORT', 'OSPP', 'PQ'] }

      context 'with post_quantum unset' do
        let(:params) { { subpolicies: ['PQ'] } }

        it('leaves the requested sub-policies alone') { expect_policy('DEFAULT:PQ') }
      end

      context 'with post_quantum => true' do
        let(:params) { { post_quantum: true } }

        it { expect_policy('DEFAULT:PQ') }

        context 'on a FIPS host' do
          let(:fips_enabled) { true }

          it { expect_policy('FIPS:PQ') }
        end
      end

      context 'with post_quantum => false' do
        let(:global_policy) { 'DEFAULT:OSPP:PQ' }
        let(:params) { { post_quantum: false } }

        it('removes PQ') { expect_policy('DEFAULT:OSPP') }
      end
    end

    context 'on a release where PQ is opt-out (EL10)' do
      let(:sub_policies_available) { ['AD-SUPPORT', 'NO-PQ', 'OSPP', 'TEST-PQ'] }

      context 'with post_quantum => true' do
        let(:global_policy) { 'DEFAULT:NO-PQ' }
        let(:params) { { post_quantum: true } }

        it('removes NO-PQ') { expect_policy('DEFAULT') }
      end

      context 'with post_quantum => false' do
        let(:params) { { post_quantum: false } }

        it { expect_policy('DEFAULT:NO-PQ') }

        context 'on a FIPS host' do
          let(:fips_enabled) { true }

          it { expect_policy('FIPS:NO-PQ') }
        end

        context 'and PQ requested in ensure' do
          let(:params) { { ensure: 'DEFAULT:PQ', post_quantum: false } }

          it('lets post_quantum win') { expect_policy('DEFAULT:NO-PQ') }
        end
      end
    end

    context 'on a release with no post-quantum algorithms (EL8)' do
      context 'with post_quantum => true' do
        let(:params) { { post_quantum: true } }

        it('changes nothing') { expect_policy('DEFAULT') }
      end

      context 'with post_quantum => false' do
        let(:params) { { post_quantum: false } }

        it('changes nothing') { expect_policy('DEFAULT') }
      end
    end
  end
end
