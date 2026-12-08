# @summary Configure the system crypto policy settings
#
# @param ensure
#   The global system crypto policy to enforce (DEFAULT, FIPS, etc). You may specify subpolicies here,
#   however, it is recommended to use the `subpolicies` parameter for clarity or specify your own
#   in `custom_subpolicies`.
#
#   * Defaults to the policy currently set on the system. On a host in FIPS
#     mode whose current policy isn't FIPS-based, it defaults to `FIPS`.
#
#   * On a host in FIPS mode, the base policy is always `FIPS` unless
#     `force_fips_override` is set, but sub-policies are kept: `DEFAULT:OSPP`
#     becomes `FIPS:OSPP`.
#
#   * Will be checked against `$facts['crypto_policy_state']['global_policies_available']`
#     and `$facts['crypto_policy_state']['sub_policies_available']`for validity
#
# @param subpolicies
#   An array of subpolicy names to apply in addition to the main policy specified
#   in the `ensure` parameter. These will be in addition to any custom_subpolicies specified.
#
# @param custom_subpolicies
#   A hash of custom subpolicy names to content that will be created in
#   `/usr/share/crypto-policies/policies/modules/` prior to applying the
#   selected policy. This allows users to create and apply their own
#   subpolicies.
# @example Using custom subpolicies in hiera
#   crypto_policy::custom_subpolicies:
#     MY_CUSTOM_SUBPOLICY:
#       content: |
#         # This is my custom subpolicy
#         algorithm = MY_CUSTOM_ALGO
#         key_size = 4096
#       ensure: present
# @param validate_policy
#   Validates the global policy and subpolicies in `$ensure` against those
#   reported by the `crypto_policy_state` fact prior to application
#
#   * Set this to `false` if the policies you are enforcing are provided during
#     the same Puppet run that applies them. The fact is gathered before the
#     catalog is applied, so policies installed by a package or by another
#     module are not yet visible to it and would otherwise fail validation.
#
#   * WARNING: With validation disabled, an invalid policy is not caught at
#     compile time. `update-crypto-policies` fails when the catalog is applied
#     instead.
#
# @param force_fips_override
#   Set this to indicate that you wish to force the system into the base
#   policy specified by `$ensure` (for example `DEFAULT`) even if the system
#   is in FIPS mode. Sub-policies are applied on FIPS hosts without it.
#
#   * WARNING: This may break all crypto on your system
#
# @param post_quantum
#   Turn the post-quantum algorithms in the system crypto policy (ML-KEM hybrid
#   key exchange and ML-DSA signatures) on or off, whichever way the OS
#   release provides them:
#
#   * `undef` (the default): leave the release's default alone.
#   * `true`: add the `PQ` sub-policy where the release has one (EL9), and
#     remove `NO-PQ` where that is how the release turns them off (EL10).
#   * `false`: remove `PQ`, and add `NO-PQ` where the release has it.
#
#   This takes precedence over `PQ` or `NO-PQ` in `ensure` or `subpolicies`.
#   On a release with no post-quantum algorithms (EL8), `true` logs a warning
#   and changes nothing, and `false` changes nothing.
#
#   The `post_quantum` key of the `crypto_policy_state` fact reports whether
#   they are in effect.
#
# @param manage_installation
#   Enables management of the system installation via the `crypto_policy::install` class
#
# @author https://github.com/simp/pupmod-simp-crypto_policy/graphs/contributors
#
class crypto_policy (
  String            $ensure              = $facts['fips_enabled'] ? {
    true    => (String($facts.dig('crypto_policy_state','global_policy')) =~ /\AFIPS(:|\z)/ ? {
        true    => $facts.dig('crypto_policy_state','global_policy'),
        default => 'FIPS',
    }),
    default => ($facts.dig('crypto_policy_state','global_policy') ? {
        undef   => 'DEFAULT',
        default => $facts.dig('crypto_policy_state','global_policy'),
    })
  },
  Array[String]     $subpolicies         = [],
  Hash              $custom_subpolicies  = {},
  Boolean           $validate_policy     = true,
  Boolean           $force_fips_override = false,
  Boolean           $manage_installation = true,
  Optional[Boolean] $post_quantum        = undef
) {
  if $manage_installation {
    include crypto_policy::install
  }

  # Ensure the directory we will be putting subpolicies into exists
  unless $custom_subpolicies.empty {
    file { '/usr/share/crypto-policies/policies/modules':
      ensure => directory,
      mode   => '0755',
      owner  => 'root',
      group  => 'root',
    }
  }

  $_policy_components = $ensure.split(':')
  $_global_policy = $_policy_components[0]
  # Remove any custom_subpolicy entries we don't want to enforce
  $_enforced_sub_policies = $custom_subpolicies.filter |$subpolicy_name, $subpolicy_params| {
    $ensure_val = $subpolicy_params.get('ensure', true)
    $ensure_val != 'absent' and $ensure_val != false
  }

  # Collect all sub policies specified in the ensure parameter plus those in the subpolicies parameter and managed in custom_subpolicies
  $_requested_sub_policies = unique($_policy_components.delete($_policy_components[0]) + $subpolicies + $_enforced_sub_policies.keys)

  # Post-quantum algorithms are opt-in on some releases (a `PQ` sub-policy)
  # and opt-out on others (a `NO-PQ` sub-policy)
  $_available_for_pq = $facts.dig('crypto_policy_state', 'sub_policies_available') ? {
    Array   => $facts.dig('crypto_policy_state', 'sub_policies_available'),
    default => [],
  }
  if $post_quantum == undef {
    $_sub_policies = $_requested_sub_policies
  }
  else {
    $_pq_opt_out = 'NO-PQ' in $_available_for_pq
    $_pq_opt_in = !$_pq_opt_out and ('PQ' in $_available_for_pq)
    $_without_pq = $_requested_sub_policies - ['PQ', 'NO-PQ']

    if $post_quantum {
      if $_pq_opt_in {
        $_sub_policies = $_without_pq + ['PQ']
      }
      else {
        unless $_pq_opt_out {
          warning("${module_name}::post_quantum is true, but this system's crypto policies have no post-quantum algorithms")
        }
        $_sub_policies = $_without_pq
      }
    }
    elsif $_pq_opt_out {
      $_sub_policies = $_without_pq + ['NO-PQ']
    }
    else {
      $_sub_policies = $_without_pq
    }
  }

  $_collected_subpolicies = $_sub_policies ? {
    []      => '',
    default => ":${_sub_policies.join(':')}",
  }

  # FIPS systems always use the FIPS base policy unless overridden; their
  # sub-policies still apply
  if $facts['fips_enabled'] and !$force_fips_override {
    $_effective_global_policy = 'FIPS'
  }
  else {
    $_effective_global_policy = $_global_policy
  }
  $_ensure = "${_effective_global_policy}${_collected_subpolicies}"

  $global_policies_available = $facts.dig('crypto_policy_state', 'global_policies_available')
  # Add any custom subpolicies to the available sub policies in case they haven't been picked up by facter yet
  $existing_sub_policies = $facts.dig('crypto_policy_state', 'sub_policies_available')

  if $existing_sub_policies == '' or $existing_sub_policies == undef {
    $existing_sub_policies_clean = []
  } else {
    $existing_sub_policies_clean = $existing_sub_policies
  }

  $sub_policies_available = unique(
    $existing_sub_policies_clean + $custom_subpolicies.keys
  )

  if $_ensure and $global_policies_available and $sub_policies_available {
    # The fact is gathered before the catalog is applied, so it cannot see
    # policies that this run installs. Users providing policies out of band can
    # set $validate_policy to false and let update-crypto-policies do the
    # checking at apply time instead.
    if $validate_policy {
      unless $_effective_global_policy in $global_policies_available {
        $_available_policies = join($global_policies_available,"', '")

        if $ensure == $_ensure {
          $ensure_message = $ensure
        } else {
          $ensure_message = "${ensure}, overridden to ${_ensure}"
        }

        fail("${module_name}::ensure (${ensure_message}) must be one of '${_available_policies}'")
      }

      unless $_sub_policies.empty or ($_sub_policies - $sub_policies_available).empty {
        $_available_sub_policies = join($sub_policies_available, "', '")
        # Any sub policies not available to use will be displayed back to the user
        $_unknown_sub_policies = join(($_sub_policies - $sub_policies_available), "', '")
        fail("${module_name}::ensure unknown sub_policies (${$_unknown_sub_policies}) must be one of '${_available_sub_policies}'")
      }
    }

    class { 'crypto_policy::update':
      command => "/usr/bin/update-crypto-policies --set ${_ensure}",
    }

    $custom_subpolicies.each |$subpolicy_name, $subpolicy_params| {
      crypto_policy::subpolicy { $subpolicy_name:
        ensure  => $subpolicy_params.get('ensure', true),
        content => $subpolicy_params['content'],
        before  => Class["${module_name}::update"],
      }
    }

    if $manage_installation {
      Class["${module_name}::install"] -> Class["${module_name}::update"]
    }

    # We Removed the "Managed by Puppet" content to accomodate el 10 os flavors
    $_crypto_config = @("CRYPTO_CONFIG")
      ${_ensure}
      | CRYPTO_CONFIG

    # This code will now fire off an 'update-crypto-policies --set $crypto-policy::_enable' if the file has changed
    # There is a bug in the 'update-crytpo-policies' binary in el10 that causes it to not apply the policy specified
    # in /etc/crypto-policies/config, so you are forced to use the --set command to apply it appropriately.
    file { '/etc/crypto-policies/config':
      owner                   => 'root',
      group                   => 'root',
      mode                    => '0644',
      # The update-crypto-policy command will reset the context every run, causing flapping without this parameter
      selinux_ignore_defaults => true,
      content                 => $_crypto_config,
      notify                  => Class["${module_name}::update"],
    }
  }
}
