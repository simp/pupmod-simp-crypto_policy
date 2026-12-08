[![License](https://img.shields.io/:license-apache-blue.svg)](http://www.apache.org/licenses/LICENSE-2.0.html)
[![CII Best Practices](https://bestpractices.coreinfrastructure.org/projects/73/badge)](https://bestpractices.coreinfrastructure.org/projects/73)
[![Puppet Forge](https://img.shields.io/puppetforge/v/simp/crypto_policy.svg)](https://forge.puppetlabs.com/simp/crypto_policy)
[![Puppet Forge Downloads](https://img.shields.io/puppetforge/dt/simp/crypto_policy.svg)](https://forge.puppetlabs.com/simp/crypto_policy)
[![Build Status](https://travis-ci.org/simp/pupmod-simp-crypto_policy.svg)](https://travis-ci.org/simp/pupmod-simp-crypto_policy)

# pupmod-simp-crypto_policy

#### Table of Contents

<!-- vim-markdown-toc GFM -->

* [Description](#description)
* [> system inaccessible.](#-system-inaccessible)
* [Setup](#setup)
  * [What crypto_policy affects](#what-crypto_policy-affects)
* [Usage](#usage)
* [Reference](#reference)
* [Limitations](#limitations)
* [Development](#development)

<!-- vim-markdown-toc -->

## Description

Manage, and provide information about, the system-wide crypto policies.

See `update-crypto-policy(8)` for additional information.

----------------------------------------------------------------------------
> **WARNING**
> There are issues with `crypto-policies < 20190000` which may render a FIPS
> system inaccessible.
----------------------------------------------------------------------------

## Setup

### What crypto_policy affects

Manages the system-wide crypto policy.

Applications may opt-in, or out, of usage by following the steps outlined in
`update-crypto-policy(8)`.

## Usage

    class { 'crypto_policy': }

With no parameters set, the class keeps the policy currently set on the host.
On a host in FIPS mode it enforces a FIPS-based policy.

### FIPS mode

On a host in FIPS mode (the `fips_enabled` fact is true), the base policy is
always `FIPS` unless `force_fips_override` is set. Sub-policies still apply,
so this applies `FIPS:OSPP`:

```yaml
crypto_policy::ensure: 'DEFAULT:OSPP'
```

### Post-quantum algorithms

EL9 ships the post-quantum algorithms (ML-KEM hybrid key exchange and ML-DSA)
off, with a `PQ` sub-policy to turn them on. EL10 ships them on, with a
`NO-PQ` sub-policy to turn them off. EL8 doesn't have them. To set this the
same way on every release:

```yaml
crypto_policy::post_quantum: true   # or false
```

Leave it unset to keep each release's default. The
`crypto_policy_state.post_quantum` fact reports whether the policy last
applied includes post-quantum key exchange.

Services that SIMP configures with their own cipher or key-exchange lists,
instead of the system policy, don't get these algorithms from the policy.

## Reference

See [REFERENCE.md](./REFERENCE.md) for the full module reference.

## Limitations

SIMP Puppet modules are generally intended for use on Red Hat Enterprise
Linux and compatible distributions, such as CentOS. Please see the
[`metadata.json` file](./metadata.json) for the most up-to-date list of
supported operating systems, Puppet versions, and module dependencies.

## Development

Please read our [Contribution Guide](https://simp.readthedocs.io/en/stable/contributors_guide/index.html).

If you find any issues, they can be submitted to our
[JIRA](https://simp-project.atlassian.net).
