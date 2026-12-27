# Data manifest

Archives as downloaded. Sizes in GB (10^9 bytes). The listing digest is the SHA-256 of the
sorted lines "member name,uncompressed size" (CAShift) or "member name,uncompressed
size,CRC-32" (LID-DS) and identifies the exact set of recordings.

## CAShift code

| Archive | Bytes | MD5 | Commit | Files |
|---|---|---|---|---|
| CAShift-master.zip | 1797676 | 5b3d8a6de9f6fa9b507532e4baec0db5 | b9917fe559d6cce0771334b4f5e8b30ffb8108f6 | 232 |

## CAShift recordings

### Attacks.zip

Bytes: 3315457345. MD5: 93210b5295b380ce883ba0705d74d7d1.

| Set | Recordings | Compressed GB | Uncompressed GB | Listing digest |
|---|---|---|---|---|
| CVE-2015-8562 | 100 | 0.09 | 0.77 | effdb231717a28dc |
| CVE-2016-10033 | 100 | 0.08 | 0.71 | b601bce16dd221d2 |
| CVE-2016-4029 | 100 | 0.14 | 1.16 | 7b73c926a20f75ed |
| CVE-2016-5487 | 100 | 0.07 | 0.58 | 41a49c30d50b9a26 |
| CVE-2017-8917 | 100 | 0.10 | 0.81 | 3c522ee84c1d43ce |
| CVE-2019-17671 | 100 | 0.08 | 0.66 | f588fc14dfd96fc2 |
| CVE-2019-5736 | 100 | 0.06 | 0.54 | 45deda3e97d2afe7 |
| CVE-2019-8341 | 100 | 0.08 | 0.63 | ee6f473c06dc10e6 |
| CVE-2020-14386 | 100 | 0.26 | 2.06 | 02d7768287134df2 |
| CVE-2020-15257 | 100 | 0.15 | 1.13 | 2fcc5ad915365b2f |
| CVE-2021-23132 | 100 | 0.07 | 0.58 | eb73a2ebcbe9fa30 |
| CVE-2021-25742 | 100 | 0.08 | 0.77 | 13782e364a13253e |
| CVE-2021-25743 | 100 | 0.22 | 1.74 | da23e6e5092d11eb |
| CVE-2021-30465 | 100 | 0.60 | 4.48 | 13741d7b5c706de0 |
| CVE-2022-1708 | 100 | 0.47 | 3.62 | 9f12e1eba77cfea2 |
| CVE-2023-23752 | 100 | 0.10 | 0.83 | df08d51eb2ec9a39 |
| CVE-2024-1086 | 100 | 0.12 | 0.97 | a59fef3a09f1ce3d |
| CVE-2024-21626 | 100 | 0.34 | 2.57 | 10a710f37302a4fe |
| CWE-200 | 100 | 0.11 | 0.89 | 80a35cd7aafa7154 |
| CWE-400 | 100 | 0.10 | 0.82 | cc33deb3a3d72709 |

### Normal.zip

Bytes: 17736092566. MD5: a7801abaef40915dbec19f63f3662006.

| Set | Recordings | Compressed GB | Uncompressed GB | Listing digest |
|---|---|---|---|---|
| wordpress-5.6-containerd-runc | 1499 | 2.70 | 21.72 | e56a70336dde1dae |
| jinja-2-containerd-runc | 1499 | 2.31 | 18.69 | 0c6ce4c3f41bcaea |
| joomla-3-containerd-runc | 1499 | 3.18 | 27.80 | b64218511352aab0 |
| wordpress-4-containerd-runc | 1499 | 2.38 | 19.48 | d2deab1c2a61b095 |
| wordpress-6-containerd-gvisor | 1499 | 4.76 | 47.66 | d01ddc0151bc5256 |
| wordpress-6-containerd-runc | 1489 | 2.42 | 19.69 | 67da42796a11b328 |

### wordpress-6-crio-runc.zip

Bytes: 4596845951. MD5: 9df6e05228b434e4845925f61227e533.

| Set | Recordings | Compressed GB | Uncompressed GB | Listing digest |
|---|---|---|---|---|
| wordpress-6-crio-runc | 1499 | 4.60 | 37.31 | 505922fbceebabdb |

## LID-DS 2021

| Archive | Bytes | MD5 | Training | Validation | Test normal | Test attack |
|---|---|---|---|---|---|---|
| Bruteforce_CWE-307.zip | 1351790868 | 7740d341e2adba321f8d71fbd61ac95c | 210 | 60 | 768 | 139 |
| CVE-2012-2122.zip | 710616463 | 17f426320f08f592b349eccf2ea913b9 | 210 | 60 | 762 | 120 |
| CVE-2014-0160.zip | 410943665 | 934d8ffae74c2034302a9be1a12b6481 | 210 | 60 | 758 | 120 |
| CVE-2017-12635_6.zip | 13048063611 | f39364a394e4a2b75f83b9679afe0ba8 | 208 | 58 | 753 | 119 |
| CVE-2017-7529.zip | 6129362561 | 461be4e6eea69d7cd1d086619d98168a | 210 | 52 | 729 | 119 |
| CVE-2018-3760.zip | 4295182168 | 08be1bf8d02086db2404cb02301d8ac7 | 210 | 60 | 737 | 122 |
| CVE-2019-5418.zip | 7766507272 | d2bf8696724862c57f8677dce31f6044 | 210 | 60 | 760 | 120 |
| CVE-2020-13942.zip | 16378956107 | 0ec7bdaa25844f33d4910d11be61260c | 211 | 60 | 756 | 118 |
| CVE-2020-23839.zip | 1495561854 | 351632d5689974b747937516c450e7cd | 210 | 57 | 760 | 120 |
| CVE-2020-9484.zip | 5493601765 | f3ca4047a4450ed393c4ef501a8091ce | 210 | 60 | 759 | 120 |
| CWE-89-SQL-injection.zip | 3954598058 | 063a34a414b738205b3a64411df8321e | 210 | 60 | 760 | 120 |
| EPS_CWE-434.zip | 10725890972 | 0709dfe415fbb94036d139736df02ebf | 210 | 60 | 759 | 121 |
| Juice-Shop.zip | 7838732869 | 34d6da05654e08e91c74055f2c6387e5 | 210 | 60 | 760 | 121 |
| PHP_CWE-434.zip | 4045353989 | 844398ce8f532609d8e414bb5ab98270 | 210 | 59 | 760 | 118 |
| ZipSlip.zip | 9370425142 | 5cbb608420b87af6fba8dd39b0a415ac | 210 | 59 | 760 | 118 |

Listing digests of the LID-DS parts are in data_manifest.json.
