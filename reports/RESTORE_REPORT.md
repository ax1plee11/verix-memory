# Восстановление

```json
{
  "status": "PASSED",
  "duration_seconds": 364.55055650000577,
  "restore_code_version": "9245de4272e86b4ba2e4910f14ac58145dd800c8",
  "restored_statistics": {
    "total_nodes": 5344839,
    "total_relationships": 9633083,
    "cwe_catalog_types": {
      "Weakness": 984,
      "View": 62
    },
    "nodes": [
      {
        "label": "Advisory",
        "count": 495716
      },
      {
        "label": "Control",
        "count": 590
      },
      {
        "label": "Entity",
        "count": 1774665
      },
      {
        "label": "Fact",
        "count": 3569901
      },
      {
        "label": "ImportRun",
        "count": 90
      },
      {
        "label": "ReferenceDocument",
        "count": 224
      },
      {
        "label": "RiskAssessment",
        "count": 832203
      },
      {
        "label": "SchemaMetadata",
        "count": 1
      },
      {
        "label": "SchemaMigration",
        "count": 2
      },
      {
        "label": "Snapshot",
        "count": 88
      },
      {
        "label": "Source",
        "count": 45
      },
      {
        "label": "SystemStatistics",
        "count": 1
      },
      {
        "label": "Vulnerability",
        "count": 444886
      },
      {
        "label": "Weakness",
        "count": 1046
      },
      {
        "label": "WriterLock",
        "count": 46
      }
    ],
    "relationships": [
      {
        "type": "ASSESSMENT_OF",
        "count": 835806
      },
      {
        "type": "CLASSIFICATION_ASSERTION",
        "count": 1657297
      },
      {
        "type": "DESCRIBES",
        "count": 3569901
      },
      {
        "type": "FROM_SOURCE",
        "count": 88
      },
      {
        "type": "IMPORTS",
        "count": 90
      },
      {
        "type": "IN_SNAPSHOT",
        "count": 3569901
      }
    ],
    "sources": [
      {
        "source": {
          "checked_at": "2026-12-10T18:46:14.840646+00:00",
          "content_sha256": "cdf9fb9ba7db9bc818ba6273aa1787ef1c27762a66899554c7e5d4464b2a5c43",
          "snapshot_id": "alpine-cdf9fb9ba7db9bc818ba6273aa1787ef1c27762a66899554c7e5d4464b2a5c43",
          "external_id": "alpine",
          "retrieved_at": "2026-12-10T18:46:14.840646+00:00",
          "source_url": "https://secdb.alpinelinux.org/",
          "url": "https://secdb.alpinelinux.org/",
          "latest_snapshot": "alpine-cdf9fb9ba7db9bc818ba6273aa1787ef1c27762a66899554c7e5d4464b2a5c43",
          "source_version": "supported-branches-2026-12-10",
          "updated_at": "2026-12-10T18:46:24.133630+00:00",
          "license_ref": "https://alpinelinux.org/about.html",
          "validation_status": "VERIFIED",
          "source_id": "alpine"
        }
      },
      {
        "source": {
          "checked_at": "2026-11-13T11:52:31Z",
          "content_sha256": "8201b20eec2908c3380ac600c91c8ba746346fbb808859366abb232027532311",
          "snapshot_id": "asvs-8201b20eec2908c3380ac600c91c8ba746346fbb808859366abb232027532311",
          "external_id": "asvs",
          "retrieved_at": "2026-11-13T11:52:31Z",
          "source_url": "https://raw.githubusercontent.com/OWASP/ASVS/master/5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.flat.json",
          "url": "https://raw.githubusercontent.com/OWASP/ASVS/master/5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.flat.json",
          "latest_snapshot": "asvs-8201b20eec2908c3380ac600c91c8ba746346fbb808859366abb232027532311",
          "source_version": "5.0",
          "updated_at": "2026-12-10T18:20:36.537661+00:00",
          "license_ref": "CC-BY-SA-4.0_attribution_and_sharealike",
          "validation_status": "VERIFIED",
          "source_id": "asvs"
        }
      },
      {
        "source": {
          "checked_at": "2026-12-10T18:27:58.106638+00:00",
          "snapshot_id": "cvelist-ea9470ed6844b9d99a1c66c34ab636fe131890582493ac397a2564275b380881-parser2",
          "content_sha256": "ea9470ed6844b9d99a1c66c34ab636fe131890582493ac397a2564275b380881",
          "external_id": "cvelist",
          "retrieved_at": "2026-12-10T18:27:58.106638+00:00",
          "source_url": "https://codeload.github.com/CVEProject/cvelistV5/zip/refs/heads/main",
          "url": "https://codeload.github.com/CVEProject/cvelistV5/zip/refs/heads/main",
          "latest_snapshot": "cvelist-ea9470ed6844b9d99a1c66c34ab636fe131890582493ac397a2564275b380881-parser2",
          "source_version": "main snapshot",
          "updated_at": "2026-12-10T20:48:08.109731+00:00",
          "license_ref": "https://www.cve.org/Legal/TermsOfUse",
          "validation_status": "VERIFIED",
          "source_id": "cvelist"
        }
      },
      {
        "source": {
          "checked_at": "2026-12-10T18:26:54.689602+00:00",
          "content_sha256": "7ae14b33774836f2214de4fa0289c14422f71fee4aa22e43305773a5f882ca79",
          "snapshot_id": "cvss-7ae14b33774836f2214de4fa0289c14422f71fee4aa22e43305773a5f882ca79",
          "external_id": "cvss",
          "retrieved_at": "2026-12-10T18:26:54.689602+00:00",
          "source_url": "https://www.first.org/cvss/",
          "latest_snapshot": "cvss-7ae14b33774836f2214de4fa0289c14422f71fee4aa22e43305773a5f882ca79",
          "url": "https://www.first.org/cvss/",
          "source_version": "3.0/3.1/4.0",
          "updated_at": "2026-12-10T18:30:22.565270+00:00",
          "license_ref": "https://www.first.org/cvss/faq",
          "validation_status": "VERIFIED",
          "source_id": "cvss"
        }
      },
      {
        "source": {
          "checked_at": "2026-12-10T20:19:16.018344+00:00",
          "content_sha256": "bcda44c9abf61ff977f50c3c6649eea5a97a7b0626b0396c2c3ec4bfb973a3dc",
          "snapshot_id": "cwe-bcda44c9abf61ff977f50c3c6649eea5a97a7b0626b0396c2c3ec4bfb973a3dc-parser3",
          "external_id": "cwe",
          "retrieved_at": "2026-12-10T20:19:16.018344+00:00",
          "source_url": "https://cwe.mitre.org/data/xml/cwec_v5.0.xml.zip",
          "url": "https://cwe.mitre.org/data/xml/cwec_v5.0.xml.zip",
          "latest_snapshot": "cwe-bcda44c9abf61ff977f50c3c6649eea5a97a7b0626b0396c2c3ec4bfb973a3dc-parser3",
          "source_version": "5.0",
          "updated_at": "2026-12-11T14:44:19.539960+00:00",
          "license_ref": "https://cwe.mitre.org/about/termsofuse.html",
          "validation_status": "VERIFIED",
          "source_id": "cwe"
        }
      },
      {
        "source": {
          "checked_at": "2026-12-10T18:35:10.741124+00:00",
          "content_sha256": "f617038be6c5a26721d2d967c0f0b9f645b753552234c2a28d8cd598163c8a86",
          "snapshot_id": "debian-f617038be6c5a26721d2d967c0f0b9f645b753552234c2a28d8cd598163c8a86",
          "external_id": "debian",
          "retrieved_at": "2026-12-10T18:35:10.741124+00:00",
          "source_url": "https://security-tracker.debian.org/tracker/data/json",
          "url": "https://security-tracker.debian.org/tracker/data/json",
          "latest_snapshot": "debian-f617038be6c5a26721d2d967c0f0b9f645b753552234c2a28d8cd598163c8a86",
          "source_version": "branches-bookworm-trixie",
          "updated_at": "2026-12-10T18:41:26.587370+00:00",
          "license_ref": "https://www.debian.org/license",
          "validation_status": "VERIFIED",
          "source_id": "debian"
        }
      },
      {
        "source": {
          "checked_at": "2026-12-10T18:36:10.446671+00:00",
          "content_sha256": "261af47b35c938b6689c83e1504daa8f0b21c2d61b8e0a9de824824a1e96d364",
          "snapshot_id": "defense-cards-261af47b35c938b6689c83e1504daa8f0b21c2d61b8e0a9de824824a1e96d364",
          "external_id": "defense-cards",
          "retrieved_at": "2026-12-10T18:36:10.446671+00:00",
          "source_url": "https://github.com/OWASP/CheatSheetSeries",
          "url": "https://github.com/OWASP/CheatSheetSeries",
          "latest_snapshot": "defense-cards-261af47b35c938b6689c83e1504daa8f0b21c2d61b8e0a9de824824a1e96d364",
          "source_version": "1ca2a035f5dcac1faa48328b4cc7894793eb6c9a",
          "updated_at": "2026-12-10T18:41:37.855714+00:00",
          "license_ref": "CC-BY-SA-4.0",
          "validation_status": "VERIFIED",
          "source_id": "defense-cards"
        }
      },
      {
        "source": {
          "checked_at": "2026-12-10T20:19:12.708925+00:00",
          "content_sha256": "e0d24d6c8cca4b7e317e637ba24d6280690897c8d73fe4879152e321d5848820",
          "snapshot_id": "epss-e0d24d6c8cca4b7e317e637ba24d6280690897c8d73fe4879152e321d5848820",
          "external_id": "epss",
          "retrieved_at": "2026-12-10T18:38:40.681059+00:00",
          "source_url": "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
          "latest_snapshot": "epss-e0d24d6c8cca4b7e317e637ba24d6280690897c8d73fe4879152e321d5848820",
          "url": "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
          "source_version": "daily-current",
          "updated_at": "2026-12-10T18:45:21.402126+00:00",
          "license_ref": "https://www.first.org/epss/",
          "validation_status": "VERIFIED",
          "source_id": "epss"
        }
      },
      {
        "source": {
          "checked_at": "2026-12-10T20:19:10.720479+00:00",
          "content_sha256": "b26039de3706266456186c8e8325a1f189d018f18afd884020ceb018a6c6c436",
          "snapshot_id": "kev-b26039de3706266456186c8e8325a1f189d018f18afd884020ceb018a6c6c436-parser2",
          "external_id": "kev",
          "retrieved_at": "2026-12-10T20:19:10.720479+00:00",
          "source_url": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
          "latest_snapshot": "kev-b26039de3706266456186c8e8325a1f189d018f18afd884020ceb018a6c6c436-parser2",
          "url": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
          "source_version": "current",
          "updated_at": "2026-12-11T14:44:17.210509+00:00",
          "license_ref": "https://www.cisa.gov/about/website-policies/website-privacy-policy",
          "validation_status": "VERIFIED",
          "source_id": "kev"
        }
      },
      {
        "source": {
          "checked_at": "2026-12-10T18:38:05.992907+00:00",
          "content_sha256": "aa78eb4b850cdb59f7bd87f2cf2aee260ffef91fd1ebe7452ca557d7ab800f18",
          "snapshot_id": "nist-csf-aa78eb4b850cdb59f7bd87f2cf2aee260ffef91fd1ebe7452ca557d7ab800f18",
          "external_id": "nist-csf",
          "retrieved_at": "2026-12-10T18:38:05.992907+00:00",
          "source_url": "https://raw.githubusercontent.com/usnistgov/oscal-content/main/nist.gov/CSF/v2.0/json/NIST_CSF_v2.0_catalog.json",
          "url": "https://raw.githubusercontent.com/usnistgov/oscal-content/main/nist.gov/CSF/v2.0/json/NIST_CSF_v2.0_catalog.json",
          "latest_snapshot": "nist-csf-aa78eb4b850cdb59f7bd87f2cf2aee260ffef91fd1ebe7452ca557d7ab800f18",
          "source_version": "2.0",
          "updated_at": "2026-12-10T18:41:38.104716+00:00",
          "license_ref": "https://www.nist.gov/open/license",
          "validation_status": "VERIFIED",
          "source_id": "nist-csf"
        }
      },
      {
        "source": {
          "checked_at": "2026-12-10T20:19:17.523773+00:00",
          "content_sha256": "ecee87c33a27fd778eff1f41fbf98dee8e38c58f057dec3c69c59f4e7d34af7f",
          "snapshot_id": "nvd-2002-ecee87c33a27fd778eff1f41fbf98dee8e38c58f057dec3c69c59f4e7d34af7f-parser3",
          "external_id": "nvd-2002",
          "retrieved_at": "2026-12-10T20:19:17.523773+00:00",
          "source_url": "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2002.json.zip",
          "url": "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2002.json.zip",
          "latest_snapshot": "nvd-2002-ecee87c33a27fd778eff1f41fbf98dee8e38c58f057dec3c69c59f4e7d34af7f-parser3",
          "source_version": "2002",
          "updated_at": "2026-12-11T14:44:27.475963+00:00",
          "license_ref": "https://nvd.nist.gov/general/terms-of-use",
          "validation_status": "VERIFIED",
          "source_id": "nvd-2002"
        }
      },
      {
        "source": {
          "checked_at": "2026-12-10T20:19:18.786896+00:00",
          "content_sha256": "bdf6e293b886867fe786f1e80979c33e662e21bb56828bc0da8e35199e1af912",
          "snapshot_id": "nvd-2003-bdf6e293b886867fe786f1e80979c33e662e21bb56828bc0da8e35199e1af912-parser3",
          "external_id": "nvd-2003",
          "retrieved_at": "2026-12-10T20:19:18.786896+00:00",
          "source_url": "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2003.json.zip",
          "url": "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2003.json.zip",
          "latest_snapshot": "nvd-2003-bdf6e293b886867fe786f1e80979c33e662e21bb56828bc0da8e35199e1af912-parser3",
          "source_version": "2003",
          "updated_at": "2026-12-11T14:44:29.039392+00:00",
          "license_ref": "https://nvd.nist.gov/general/terms-of-use",
          "validation_status": "VERIFIED",
          "source_id": "nvd-2003"
        }
      },
      {
        "source": {
          "checked_at": "2026-12-10T20:19:20.424252+00:00",
          "content_sha256": "29eb69a7dad1e9619000f6972b47399e75d70f1a543804d83794acc594fd344e",
          "snapshot_id": "nvd-2004-29eb69a7dad1e9619000f6972b47399e75d70f1a543804d83794acc594fd344e-parser3",
          "external_id": "nvd-2004",
          "retrieved_at": "2026-12-10T20:19:20.424252+00:00",
          "source_url": "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2004.json.zip",
          "url": "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2004.json.zip",
          "latest_snapshot": "nvd-2004-29eb69a7dad1e9619000f6972b47399e75d70f1a543804d83794acc594fd344e-parser3",
          "source_version": "2004",
          "updated_at": "2026-12-11T14:44:31.505285+00:00",
          "license_ref": "https://nvd.nist.gov/general/terms-of-use",
          "validation_status": "VERIFIED",
          "source_id": "nvd-2004"
        }
      },
      {
        "source": {
          "checked_at": "2026-12-10T20:19:22.030595+00:00",
          "content_sha256": "e6f9489ace485a48f36041603cac8f088bf7b011797d360a270a6dbc64551ef6",
          "snapshot_id": "nvd-2005-e6f9489ace485a48f36041603cac8f088bf7b011797d360a270a6dbc64551ef6-parser3",
          "external_id": "nvd-2005",
          "retrieved_at": "2026-12-10T20:19:22.030595+00:00",
          "source_url": "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2005.json.zip",
          "url": "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2005.json.zip",
          "latest_snapshot": "nvd-2005-e6f9489ace485a48f36041603cac8f088bf7b011797d360a270a6dbc64551ef6-parser3",
          "source_version": "2005",
          "updated_at": "2026-12-11T14:44:36.202142+00:00",
          "license_ref": "https://nvd.nist.gov/general/terms-of-use",
          "validation_status": "VERIFIED",
          "source_id": "nvd-2005"
        }
      },
      {
        "source": {
          "checked_at": "2026-12-10T20:19:23.833057+00:00",
          "content_sha256": "2aa4aed6e06b680f7a84bd26f0a4fc19a393504824a32b704393fdf186d81e5a",
          "snapshot_id": "nvd-2006-2aa4aed6e06b680f7a84bd26f0a4fc19a393504824a32b704393fdf186d81e5a-parser3",
          "external_id": "nvd-2006",
          "retrieved_at": "2026-12-10T20:19:23.833057+00:00",
          "source_url": "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2006.json.zip",
          "url": "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2006.json.zip",
          "latest_snapshot": "nvd-2006-2aa4aed6e06b680f7a84bd26f0a4fc19a393504824a32b704393fdf186d81e5a-parser3",
          "source_version": "2006",
          "updated_at": "2026-12-11T14:44:43.280014+00:00",
          "license_ref": "https://nvd.nist.gov/general/terms-of-use",
          "validation_status": "VERIFIED",
          "source_id": "nvd-2006"
        }
      },
      {
        "source": {
          "checked_at": "2026-12-10T20:19:26.133072+00:00",
          "content_sha256": "df59ea85b3f3043e5dc911c8f29edbcdd23f85f4c7e7d1ed48dab9f21e5f4ab1",
          "snapshot_id": "nvd-2007-df59ea85b3f3043e5dc911c8f29edbcdd23f85f4c7e7d1ed48dab9f21e5f4ab1-parser3",
          "external_id": "nvd-2007",
          "retrieved_at": "2026-12-10T20:19:26.133072+00:00",
          "source_url": "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2007.json.zip",
          "url": "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2007.json.zip",
          "latest_snapshot": "nvd-2007-df59ea85b3f3043e5dc911c8f29edbcdd23f85f4c7e7d1ed48dab9f21e5f4ab1-parser3",
          "source_version": "2007",
          "updated_at": "2026-12-11T14:44:50.616417+00:00",
          "license_ref": "https://nvd.nist.gov/general/terms-of-use",
          "validation_status": "VERIFIED",
          "source_id": "nvd-2007"
        }
      },
      {
        "source": {
          "checked_at": "2026-12-10T20:19:27.801148+00:00",
          "content_sha256": "3276d8428323562a3bcceadc58da18b9046398ee5ba99127f61c7d0c8acde9a3",
          "snapshot_id": "nvd-2008-3276d8428323562a3bcceadc58da18b9046398ee5ba99127f61c7d0c8acde9a3-parser3",
          "external_id": "nvd-2008",
          "retrieved_at": "2026-12-10T20:19:27.801148+00:00",
          "source_url": "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2008.json.zip",
          "url": "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2008.json.zip",
          "latest_snapshot": "nvd-2008-3276d8428323562a3bcceadc58da18b9046398ee5ba99127f61c7d0c8acde9a3-parser3",
          "source_version": "2008",
          "updated_at": "2026-12-11T14:44:58.100203+00:00",
          "license_ref": "https://nvd.nist.gov/general/terms-of-use",
          "validation_status": "VERIFIED",
          "source_id": "nvd-2008"
        }
      },
      {
        "source": {
          "checked_at": "2026-12-10T20:19:29.630925+00:00",
          "content_sha256": "c02e08a15ac207626b5b3969c813b28ff8dce6f71010d814821e913ddaf128f8",
          "snapshot_id": "nvd-2009-c02e08a15ac207626b5b3969c813b28ff8dce6f71010d814821e913ddaf128f8-parser3",
          "external_id": "nvd-2009",
          "retrieved_at": "2026-12-10T20:19:29.630925+00:00",
          "source_url": "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2009.json.zip",
          "url": "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2009.json.zip",
          "latest_snapshot": "nvd-2009-c02e08a15ac207626b5b3969c813b28ff8dce6f71010d814821e913ddaf128f8-parser3",
          "source_version": "2009",
          "updated_at": "2026-12-11T14:45:03.457441+00:00",
          "license_ref": "https://nvd.nist.gov/general/terms-of-use",
          "validation_status": "VERIFIED",
          "source_id": "nvd-2009"
        }
      },
      {
        "source": {
          "checked_at": "2026-12-10T20:19:31.487750+00:00",
          "content_sha256": "f01b36e8d043b9cdddac693f428a88c6e34fdf662ae9a1992d628d65c7aa728d",
          "snapshot_id": "nvd-2010-f01b36e8d043b9cdddac693f428a88c6e34fdf662ae9a1992d628d65c7aa728d-parser3",
          "external_id": "nvd-2010",
          "retrieved_at": "2026-12-10T20:19:31.487750+00:00",
          "source_url": "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2010.json.zip",
          "url": "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2010.json.zip",
          "latest_snapshot": "nvd-2010-f01b36e8d043b9cdddac693f428a88c6e34fdf662ae9a1992d628d65c7aa728d-parser3",
          "source_version": "2010",
          "updated_at": "2026-12-11T14:45:09.822599+00:00",
          "license_ref": "https://nvd.nist.gov/general/terms-of-use",
          "validation_status": "VERIFIED",
          "source_id": "nvd-2010"
        }
      },
      {
        "source": {
          "checked_at": "2026-12-10T20:19:33.424005+00:00",
          "content_sha256": "1e02d746f9f25c27fed8d17be0ee4d2d7ed4acde92202ac8640b6456b3f29b3e",
          "snapshot_id": "nvd-2011-1e02d746f9f25c27fed8d17be0ee4d2d7ed4acde92202ac8640b6456b3f29b3e-parser3",
          "external_id": "nvd-2011",
          "retrieved_at": "2026-12-10T20:19:33.424005+00:00",
          "source_url": "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2011.json.zip",
          "url": "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2011.json.zip",
          "latest_snapshot": "nvd-2011-1e02d746f9f25c27fed8d17be0ee4d2d7ed4acde92202ac8640b6456b3f29b3e-parser3",
          "source_version": "2011",
          "updated_at": "2026-12-11T14:45:14.493743+00:00",
          "license_ref": "https://nvd.nist.gov/general/terms-of-use",
          "validation_status": "VERIFIED",
          "source_id": "nvd-2011"
        }
      },
      {
        "source": {
          "checked_at": "2026-12-10T20:19:35.379545+00:00",
          "content_sha256": "e56e97bfab1c79b198b3b9e29cabd0acd99da4d5e711a85902fc948279c2463a",
          "snapshot_id": "nvd-2012-e56e97bfab1c79b198b3b9e29cabd0acd99da4d5e711a85902fc948279c2463a-parser3",
          "external_id": "nvd-2012",
          "retrieved_at": "2026-12-10T20:19:35.379545+00:00",
          "source_url": "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2012.json.zip",
          "url": "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2012.json.zip",
          "latest_snapshot": "nvd-2012-e56e97bfab1c79b198b3b9e29cabd0acd99da4d5e711a85902fc948279c2463a-parser3",
          "source_version": "2012",
          "updated_at": "2026-12-11T14:45:20.429278+00:00",
          "license_ref": "https://nvd.nist.gov/general/terms-of-use",
          "validation_status": "VERIFIED",
          "source_id": "nvd-2012"
        }
      },
      {
        "source": {
          "checked_at": "2026-12-10T20:19:37.697737+00:00",
          "content_sha256": "62f9560a10d0e1878853a4cfe6eac1945232c8c6d51332e3df35eee2b96fb4be",
          "snapshot_id": "nvd-2013-62f9560a10d0e1878853a4cfe6eac1945232c8c6d51332e3df35eee2b96fb4be-parser3",
          "external_id": "nvd-2013",
          "retrieved_at": "2026-12-10T20:19:37.697737+00:00",
          "source_url": "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2013.json.zip",
          "url": "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2013.json.zip",
          "latest_snapshot": "nvd-2013-62f9560a10d0e1878853a4cfe6eac1945232c8c6d51332e3df35eee2b96fb4be-parser3",
          "source_version": "2013",
          "updated_at": "2026-12-11T14:45:27.967870+00:00",
          "license_ref": "https://nvd.nist.gov/general/terms-of-use",
          "validation_status": "VERIFIED",
          "source_id": "nvd-2013"
        }
      },
      {
        "source": {
          "checked_at": "2026-12-10T20:19:39.710013+00:00",
          "content_sha256": "772f7a9aecf17637df06ef2a9a218c807c9a43befc42bf1cf8d4f65ba8ed5494",
          "snapshot_id": "nvd-2014-772f7a9aecf17637df06ef2a9a218c807c9a43befc42bf1cf8d4f65ba8ed5494-parser3",
          "external_id": "nvd-2014",
          "retrieved_at": "2026-12-10T20:19:39.710013+00:00",
          "source_url": "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2014.json.zip",
          "url": "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2014.json.zip",
          "latest_snapshot": "nvd-2014-772f7a9aecf17637df06ef2a9a218c807c9a43befc42bf1cf8d4f65ba8ed5494-parser3",
          "source_version": "2014",
          "updated_at": "2026-12-11T14:45:35.257250+00:00",
          "license_ref": "https://nvd.nist.gov/general/terms-of-use",
          "validation_status": "VERIFIED",
          "source_id": "nvd-2014"
        }
      },
      {
        "source": {
          "checked_at": "2026-12-10T20:19:41.515923+00:00",
          "content_sha256": "2ee7c39c1e8257a7efb6064e2113f1b8b28b4d5f59440749ba74c58343aa5c19",
          "snapshot_id": "nvd-2015-2ee7c39c1e8257a7efb6064e2113f1b8b28b4d5f59440749ba74c58343aa5c19-parser3",
          "external_id": "nvd-2015",
          "retrieved_at": "2026-12-10T20:19:41.515923+00:00",
          "source_url": "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2015.json.zip",
          "url": "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2015.json.zip",
          "latest_snapshot": "nvd-2015-2ee7c39c1e8257a7efb6064e2113f1b8b28b4d5f59440749ba74c58343aa5c19-parser3",
          "source_version": "2015",
          "updated_at": "2026-12-11T14:45:43.625000+00:00",
          "license_ref": "https://nvd.nist.gov/general/terms-of-use",
          "validation_status": "VERIFIED",
          "source_id": "nvd-2015"
        }
      },
      {
        "source": {
          "checked_at": "2026-12-10T20:19:44.076865+00:00",
          "content_sha256": "14f8c894fc9ff63e3222e290168a4523043cb1af0172201b73652793d89c6275",
          "snapshot_id": "nvd-2016-14f8c894fc9ff63e3222e290168a4523043cb1af0172201b73652793d89c6275-parser3",
          "external_id": "nvd-2016",
          "retrieved_at": "2026-12-10T20:19:44.076865+00:00",
          "source_url": "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2016.json.zip",
          "url": "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2016.json.zip",
          "latest_snapshot": "nvd-2016-14f8c894fc9ff63e3222e290168a4523043cb1af0172201b73652793d89c6275-parser3",
          "source_version": "2016",
          "updated_at": "2026-12-11T14:45:53.584123+00:00",
          "license_ref": "https://nvd.nist.gov/general/terms-of-use",
          "validation_status": "VERIFIED",
          "source_id": "nvd-2016"
        }
      },
      {
        "source": {
          "checked_at": "2026-12-10T20:19:46.491720+00:00",
          "content_sha256": "dd94886eb994f6f811cb2913eae5ab7648078e047b47af82c4d49b495c6887bd",
          "snapshot_id": "nvd-2017-dd94886eb994f6f811cb2913eae5ab7648078e047b47af82c4d49b495c6887bd-parser3",
          "external_id": "nvd-2017",
          "retrieved_at": "2026-12-10T20:19:46.491720+00:00",
          "source_url": "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2017.json.zip",
          "url": "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2017.json.zip",
          "latest_snapshot": "nvd-2017-dd94886eb994f6f811cb2913eae5ab7648078e047b47af82c4d49b495c6887bd-parser3",
          "source_version": "2017",
          "updated_at": "2026-12-11T14:46:10.820027+00:00",
          "license_ref": "https://nvd.nist.gov/general/terms-of-use",
          "validation_status": "VERIFIED",
          "source_id": "nvd-2017"
        }
      },
      {
        "source": {
          "checked_at": "2026-12-10T20:19:48.889388+00:00",
          "content_sha256": "938c3789223ea198b06446ee9c08e750927fee4adef72a025876d3344a2d1e46",
          "snapshot_id": "nvd-2018-938c3789223ea198b06446ee9c08e750927fee4adef72a025876d3344a2d1e46-parser3",
          "external_id": "nvd-2018",
          "retrieved_at": "2026-12-10T20:19:48.889388+00:00",
          "source_url": "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2018.json.zip",
          "url": "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2018.json.zip",
          "latest_snapshot": "nvd-2018-938c3789223ea198b06446ee9c08e750927fee4adef72a025876d3344a2d1e46-parser3",
          "source_version": "2018",
          "updated_at": "2026-12-11T14:46:23.915744+00:00",
          "license_ref": "https://nvd.nist.gov/general/terms-of-use",
          "validation_status": "VERIFIED",
          "source_id": "nvd-2018"
        }
      },
      {
        "source": {
          "checked_at": "2026-12-10T20:19:52.596541+00:00",
          "content_sha256": "695cefb1d86f88334b80e1cda7c8d0fa9f7c13fcae5f8ced50c422f84a35e799",
          "snapshot_id": "nvd-2019-695cefb1d86f88334b80e1cda7c8d0fa9f7c13fcae5f8ced50c422f84a35e799-parser3",
          "external_id": "nvd-2019",
          "retrieved_at": "2026-12-10T20:19:52.596541+00:00",
          "source_url": "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2019.json.zip",
          "url": "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2019.json.zip",
          "latest_snapshot": "nvd-2019-695cefb1d86f88334b80e1cda7c8d0fa9f7c13fcae5f8ced50c422f84a35e799-parser3",
          "source_version": "2019",
          "updated_at": "2026-12-11T14:46:36.852681+00:00",
          "license_ref": "https://nvd.nist.gov/general/terms-of-use",
          "validation_status": "VERIFIED",
          "source_id": "nvd-2019"
        }
      },
      {
        "source": {
          "checked_at": "2026-12-10T20:19:56.302553+00:00",
          "content_sha256": "9f5b224197ffbdea916a39691edf8d080c2ffe0ce13695b942d68e9c5cd13a15",
          "snapshot_id": "nvd-2020-9f5b224197ffbdea916a39691edf8d080c2ffe0ce13695b942d68e9c5cd13a15-parser3",
          "external_id": "nvd-2020",
          "retrieved_at": "2026-12-10T20:19:56.302553+00:00",
          "source_url": "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2020.json.zip",
          "url": "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2020.json.zip",
          "latest_snapshot": "nvd-2020-9f5b224197ffbdea916a39691edf8d080c2ffe0ce13695b942d68e9c5cd13a15-parser3",
          "source_version": "2020",
          "updated_at": "2026-12-11T14:46:58.672470+00:00",
          "license_ref": "https://nvd.nist.gov/general/terms-of-use",
          "validation_status": "VERIFIED",
          "source_id": "nvd-2020"
        }
      },
      {
        "source": {
          "checked_at": "2026-12-10T20:20:00.735761+00:00",
          "content_sha256": "add059c58b9af1063666bbff881243e2046715ac9c7cd2c13ccc34d219e57dd4",
          "snapshot_id": "nvd-2021-add059c58b9af1063666bbff881243e2046715ac9c7cd2c13ccc34d219e57dd4-parser3",
          "external_id": "nvd-2021",
          "retrieved_at": "2026-12-10T20:20:00.735761+00:00",
          "source_url": "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2021.json.zip",
          "url": "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2021.json.zip",
          "latest_snapshot": "nvd-2021-add059c58b9af1063666bbff881243e2046715ac9c7cd2c13ccc34d219e57dd4-parser3",
          "source_version": "2021",
          "updated_at": "2026-12-11T14:47:16.067543+00:00",
          "license_ref": "https://nvd.nist.gov/general/terms-of-use",
          "validation_status": "VERIFIED",
          "source_id": "nvd-2021"
        }
      },
      {
        "source": {
          "checked_at": "2026-12-10T20:20:17.178501+00:00",
          "content_sha256": "9fdd014a308ea267e54bdb43618731e5de5d55f42ac0625238dcca68c06a9dcd",
          "snapshot_id": "nvd-2022-9fdd014a308ea267e54bdb43618731e5de5d55f42ac0625238dcca68c06a9dcd-parser3",
          "external_id": "nvd-2022",
          "retrieved_at": "2026-12-10T20:20:17.178501+00:00",
          "source_url": "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2022.json.zip",
          "url": "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2022.json.zip",
          "latest_snapshot": "nvd-2022-9fdd014a308ea267e54bdb43618731e5de5d55f42ac0625238dcca68c06a9dcd-parser3",
          "source_version": "2022",
          "updated_at": "2026-12-11T14:47:36.306680+00:00",
          "license_ref": "https://nvd.nist.gov/general/terms-of-use",
          "validation_status": "VERIFIED",
          "source_id": "nvd-2022"
        }
      },
      {
        "source": {
          "checked_at": "2026-12-10T20:20:20.844638+00:00",
          "content_sha256": "ccbf92ffafe953d2b05f22ec6b1b854ad47829f4cd97dfcc840093739b81ddb8",
          "snapshot_id": "nvd-2023-ccbf92ffafe953d2b05f22ec6b1b854ad47829f4cd97dfcc840093739b81ddb8-parser3",
          "external_id": "nvd-2023",
          "retrieved_at": "2026-12-10T20:20:20.844638+00:00",
          "source_url": "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2023.json.zip",
          "url": "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2023.json.zip",
          "latest_snapshot": "nvd-2023-ccbf92ffafe953d2b05f22ec6b1b854ad47829f4cd97dfcc840093739b81ddb8-parser3",
          "source_version": "2023",
          "updated_at": "2026-12-11T14:47:59.810329+00:00",
          "license_ref": "https://nvd.nist.gov/general/terms-of-use",
          "validation_status": "VERIFIED",
          "source_id": "nvd-2023"
        }
      },
      {
        "source": {
          "checked_at": "2026-12-10T20:20:25.800486+00:00",
          "content_sha256": "f28f8f39a392423fe4f2b97880d4a373ebadd1acdfbf25cb7521eedaeead4520",
          "snapshot_id": "nvd-2024-f28f8f39a392423fe4f2b97880d4a373ebadd1acdfbf25cb7521eedaeead4520-parser3",
          "external_id": "nvd-2024",
          "retrieved_at": "2026-12-10T20:20:25.800486+00:00",
          "source_url": "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2024.json.zip",
          "url": "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2024.json.zip",
          "latest_snapshot": "nvd-2024-f28f8f39a392423fe4f2b97880d4a373ebadd1acdfbf25cb7521eedaeead4520-parser3",
          "source_version": "2024",
          "updated_at": "2026-12-11T14:48:33.346379+00:00",
          "license_ref": "https://nvd.nist.gov/general/terms-of-use",
          "validation_status": "VERIFIED",
          "source_id": "nvd-2024"
        }
      },
      {
        "source": {
          "checked_at": "2026-12-10T20:20:32.293239+00:00",
          "content_sha256": "0895b4063907da4692e98091f3018ca96a84eb1845d9d878c260dcfce41b5c8e",
          "snapshot_id": "nvd-2025-0895b4063907da4692e98091f3018ca96a84eb1845d9d878c260dcfce41b5c8e-parser3",
          "external_id": "nvd-2025",
          "retrieved_at": "2026-12-10T20:20:32.293239+00:00",
          "source_url": "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2025.json.zip",
          "url": "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2025.json.zip",
          "latest_snapshot": "nvd-2025-0895b4063907da4692e98091f3018ca96a84eb1845d9d878c260dcfce41b5c8e-parser3",
          "source_version": "2025",
          "updated_at": "2026-12-11T14:49:15.782466+00:00",
          "license_ref": "https://nvd.nist.gov/general/terms-of-use",
          "validation_status": "VERIFIED",
          "source_id": "nvd-2025"
        }
      },
      {
        "source": {
          "checked_at": "2026-12-10T20:20:44.617579+00:00",
          "content_sha256": "6f26dcc5b5b71b6f3aa6882c9e47a2b8f70433bd82fc5a0950691185dc5ea205",
          "snapshot_id": "nvd-2026-6f26dcc5b5b71b6f3aa6882c9e47a2b8f70433bd82fc5a0950691185dc5ea205-parser3",
          "external_id": "nvd-2026",
          "retrieved_at": "2026-12-10T20:20:44.617579+00:00",
          "source_url": "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2026.json.zip",
          "url": "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2026.json.zip",
          "latest_snapshot": "nvd-2026-6f26dcc5b5b71b6f3aa6882c9e47a2b8f70433bd82fc5a0950691185dc5ea205-parser3",
          "source_version": "2026",
          "updated_at": "2026-12-11T14:50:35.503622+00:00",
          "license_ref": "https://nvd.nist.gov/general/terms-of-use",
          "validation_status": "VERIFIED",
          "source_id": "nvd-2026"
        }
      },
      {
        "source": {
          "checked_at": "2026-12-10T18:32:39.854146+00:00",
          "snapshot_id": "osv-crates.io-5c79dd5f41a8f8b95a47db477998112bdbca964404428a82ac6f7e221cf6f4d9-parser3",
          "content_sha256": "5c79dd5f41a8f8b95a47db477998112bdbca964404428a82ac6f7e221cf6f4d9",
          "external_id": "osv-crates.io",
          "retrieved_at": "2026-12-10T18:32:39.854146+00:00",
          "source_url": "https://storage.googleapis.com/osv-vulnerabilities/crates.io/all.zip",
          "url": "https://storage.googleapis.com/osv-vulnerabilities/crates.io/all.zip",
          "latest_snapshot": "osv-crates.io-5c79dd5f41a8f8b95a47db477998112bdbca964404428a82ac6f7e221cf6f4d9-parser3",
          "source_version": "download-2026-12-10T18:32:39.847185+00:00",
          "updated_at": "2026-12-10T20:51:31.550688+00:00",
          "license_ref": "https://google.github.io/osv.dev/data/",
          "validation_status": "VERIFIED",
          "source_id": "osv-crates.io"
        }
      },
      {
        "source": {
          "checked_at": "2026-12-10T18:32:36.170766+00:00",
          "snapshot_id": "osv-go-301b2289781658e019eaf7025ca85e219fcd77a662fc2d6eaf076fafda0cbb65-parser3",
          "content_sha256": "301b2289781658e019eaf7025ca85e219fcd77a662fc2d6eaf076fafda0cbb65",
          "external_id": "osv-go",
          "retrieved_at": "2026-12-10T18:32:36.170766+00:00",
          "source_url": "https://storage.googleapis.com/osv-vulnerabilities/Go/all.zip",
          "url": "https://storage.googleapis.com/osv-vulnerabilities/Go/all.zip",
          "latest_snapshot": "osv-go-301b2289781658e019eaf7025ca85e219fcd77a662fc2d6eaf076fafda0cbb65-parser3",
          "source_version": "download-2026-12-10T18:32:36.151842+00:00",
          "updated_at": "2026-12-10T20:51:20.985776+00:00",
          "license_ref": "https://google.github.io/osv.dev/data/",
          "validation_status": "VERIFIED",
          "source_id": "osv-go"
        }
      },
      {
        "source": {
          "checked_at": "2026-12-10T18:32:38.539598+00:00",
          "snapshot_id": "osv-maven-2bdcd7757b5b50aedf99a023f92391f60a4fe0c886b45c2af26c1659943aa5df-parser3",
          "content_sha256": "2bdcd7757b5b50aedf99a023f92391f60a4fe0c886b45c2af26c1659943aa5df",
          "external_id": "osv-maven",
          "retrieved_at": "2026-12-10T18:32:38.539598+00:00",
          "source_url": "https://storage.googleapis.com/osv-vulnerabilities/Maven/all.zip",
          "url": "https://storage.googleapis.com/osv-vulnerabilities/Maven/all.zip",
          "latest_snapshot": "osv-maven-2bdcd7757b5b50aedf99a023f92391f60a4fe0c886b45c2af26c1659943aa5df-parser3",
          "source_version": "download-2026-12-10T18:32:38.523706+00:00",
          "updated_at": "2026-12-10T20:51:27.448728+00:00",
          "license_ref": "https://google.github.io/osv.dev/data/",
          "validation_status": "VERIFIED",
          "source_id": "osv-maven"
        }
      },
      {
        "source": {
          "checked_at": "2026-12-10T18:32:32.959057+00:00",
          "snapshot_id": "osv-npm-5a26ac5037a947ba65c61e92307a7b56729939f622b1380c4adfaddc20969c26-parser3",
          "content_sha256": "5a26ac5037a947ba65c61e92307a7b56729939f622b1380c4adfaddc20969c26",
          "external_id": "osv-npm",
          "retrieved_at": "2026-12-10T18:32:32.959057+00:00",
          "source_url": "https://storage.googleapis.com/osv-vulnerabilities/npm/all.zip",
          "url": "https://storage.googleapis.com/osv-vulnerabilities/npm/all.zip",
          "latest_snapshot": "osv-npm-5a26ac5037a947ba65c61e92307a7b56729939f622b1380c4adfaddc20969c26-parser3",
          "source_version": "download-2026-12-10T18:32:32.703286+00:00",
          "updated_at": "2026-12-10T20:51:08.147046+00:00",
          "license_ref": "https://google.github.io/osv.dev/data/",
          "validation_status": "VERIFIED",
          "source_id": "osv-npm"
        }
      },
      {
        "source": {
          "checked_at": "2026-12-10T18:32:40.986830+00:00",
          "snapshot_id": "osv-nuget-e677545adab961b2c3fda4a79f262611ff906b9988b7fdf47c3244a3a942e1f3-parser3",
          "content_sha256": "e677545adab961b2c3fda4a79f262611ff906b9988b7fdf47c3244a3a942e1f3",
          "external_id": "osv-nuget",
          "retrieved_at": "2026-12-10T18:32:40.986830+00:00",
          "source_url": "https://storage.googleapis.com/osv-vulnerabilities/NuGet/all.zip",
          "url": "https://storage.googleapis.com/osv-vulnerabilities/NuGet/all.zip",
          "latest_snapshot": "osv-nuget-e677545adab961b2c3fda4a79f262611ff906b9988b7fdf47c3244a3a942e1f3-parser3",
          "source_version": "download-2026-12-10T18:32:40.981533+00:00",
          "updated_at": "2026-12-10T20:51:34.287124+00:00",
          "license_ref": "https://google.github.io/osv.dev/data/",
          "validation_status": "VERIFIED",
          "source_id": "osv-nuget"
        }
      },
      {
        "source": {
          "checked_at": "2026-12-10T18:32:43.563702+00:00",
          "snapshot_id": "osv-packagist-e108e1d4cc7aa26ca3551dbe4b97311fe80dd333014c32d1f873d7c3488e2c06-parser3",
          "content_sha256": "e108e1d4cc7aa26ca3551dbe4b97311fe80dd333014c32d1f873d7c3488e2c06",
          "external_id": "osv-packagist",
          "retrieved_at": "2026-12-10T18:32:43.563702+00:00",
          "source_url": "https://storage.googleapis.com/osv-vulnerabilities/Packagist/all.zip",
          "url": "https://storage.googleapis.com/osv-vulnerabilities/Packagist/all.zip",
          "latest_snapshot": "osv-packagist-e108e1d4cc7aa26ca3551dbe4b97311fe80dd333014c32d1f873d7c3488e2c06-parser3",
          "source_version": "download-2026-12-10T18:32:43.544994+00:00",
          "updated_at": "2026-12-10T20:51:43.083900+00:00",
          "license_ref": "https://google.github.io/osv.dev/data/",
          "validation_status": "VERIFIED",
          "source_id": "osv-packagist"
        }
      },
      {
        "source": {
          "checked_at": "2026-12-10T18:31:47.234957+00:00",
          "snapshot_id": "osv-pypi-20e88afd12e0eb8e8432600303a9423277a19020916c17a201b61fedcac5bb5b-parser3",
          "content_sha256": "20e88afd12e0eb8e8432600303a9423277a19020916c17a201b61fedcac5bb5b",
          "external_id": "osv-pypi",
          "retrieved_at": "2026-12-10T18:31:47.234957+00:00",
          "source_url": "https://storage.googleapis.com/osv-vulnerabilities/PyPI/all.zip",
          "url": "https://storage.googleapis.com/osv-vulnerabilities/PyPI/all.zip",
          "latest_snapshot": "osv-pypi-20e88afd12e0eb8e8432600303a9423277a19020916c17a201b61fedcac5bb5b-parser3",
          "source_version": "download-2026-12-10T18:31:47.178216+00:00",
          "updated_at": "2026-12-10T20:48:25.334429+00:00",
          "license_ref": "https://google.github.io/osv.dev/data/",
          "validation_status": "VERIFIED",
          "source_id": "osv-pypi"
        }
      },
      {
        "source": {
          "checked_at": "2026-12-10T19:48:48.837533+00:00",
          "content_sha256": "30f8c96fc555cb30004f32546d247a06fa53bbd625c77f7aa929178a78d60751",
          "snapshot_id": "top10-2021-30f8c96fc555cb30004f32546d247a06fa53bbd625c77f7aa929178a78d60751",
          "external_id": "top10-2021",
          "retrieved_at": "2026-12-10T19:46:54.473304+00:00",
          "source_url": "https://github.com/OWASP/Top10/tree/3a31f35346c3f4e90f350395124382fa53af2afe/2021/docs/en",
          "url": "https://github.com/OWASP/Top10/tree/3a31f35346c3f4e90f350395124382fa53af2afe/2021/docs/en",
          "latest_snapshot": "top10-2021-30f8c96fc555cb30004f32546d247a06fa53bbd625c77f7aa929178a78d60751",
          "source_version": "2021",
          "updated_at": "2026-12-10T19:46:54.994042+00:00",
          "license_ref": "CC-BY-SA-4.0",
          "validation_status": "VERIFIED",
          "source_id": "top10-2021"
        }
      },
      {
        "source": {
          "checked_at": "2026-12-10T19:48:48.996647+00:00",
          "content_sha256": "1467fb5f5506ce647c1545f11265300a264688aac7d38b0a88309102c5388364",
          "snapshot_id": "top10-2025-1467fb5f5506ce647c1545f11265300a264688aac7d38b0a88309102c5388364",
          "external_id": "top10-2025",
          "retrieved_at": "2026-12-10T19:48:48.996647+00:00",
          "source_url": "https://github.com/OWASP/Top10/tree/3a31f35346c3f4e90f350395124382fa53af2afe/2025/docs/en",
          "url": "https://github.com/OWASP/Top10/tree/3a31f35346c3f4e90f350395124382fa53af2afe/2025/docs/en",
          "latest_snapshot": "top10-2025-1467fb5f5506ce647c1545f11265300a264688aac7d38b0a88309102c5388364",
          "source_version": "2025",
          "updated_at": "2026-12-10T19:48:49.184221+00:00",
          "license_ref": "CC-BY-SA-4.0",
          "validation_status": "VERIFIED",
          "source_id": "top10-2025"
        }
      },
      {
        "source": {
          "checked_at": "2026-12-10T18:39:07.937792+00:00",
          "snapshot_id": "ubuntu-17dcf5ebedd7f02447f94e1032b184470d45986b0cebeaed864dd3eb818becab-parser3",
          "content_sha256": "17dcf5ebedd7f02447f94e1032b184470d45986b0cebeaed864dd3eb818becab",
          "external_id": "ubuntu",
          "retrieved_at": "2026-12-10T18:39:07.937792+00:00",
          "source_url": "https://storage.googleapis.com/osv-vulnerabilities/Ubuntu/all.zip",
          "latest_snapshot": "ubuntu-17dcf5ebedd7f02447f94e1032b184470d45986b0cebeaed864dd3eb818becab-parser3",
          "url": "https://storage.googleapis.com/osv-vulnerabilities/Ubuntu/all.zip",
          "source_version": "download-snapshot",
          "updated_at": "2026-12-11T14:44:14.152270+00:00",
          "license_ref": "https://documentation.ubuntu.com/security/security-updates/osv/",
          "validation_status": "VERIFIED",
          "source_id": "ubuntu"
        }
      }
    ],
    "canonical_vulnerabilities": 444886,
    "canonical_advisories": 495716,
    "active_facts_by_kind": [
      {
        "kind": "Advisory",
        "count": 475011
      },
      {
        "kind": "Control",
        "count": 590
      },
      {
        "kind": "ReferenceDocument",
        "count": 224
      },
      {
        "kind": "RiskAssessment",
        "count": 426719
      },
      {
        "kind": "Vulnerability",
        "count": 889224
      },
      {
        "kind": "Weakness",
        "count": 1046
      }
    ],
    "cve_list_states": [
      {
        "state": "PUBLISHED",
        "count": 425375
      },
      {
        "state": "REJECTED",
        "count": 19511
      }
    ]
  },
  "statistics_equal": true,
  "constraints": [
    {
      "name": "entity_key"
    },
    {
      "name": "fact_key"
    },
    {
      "name": "fact_revision_key"
    },
    {
      "name": "importrun_key"
    },
    {
      "name": "job_key"
    },
    {
      "name": "knowledgeproposal_key"
    },
    {
      "name": "reviewdecision_key"
    },
    {
      "name": "schema_metadata_key"
    },
    {
      "name": "schema_migration_version"
    },
    {
      "name": "snapshot_key"
    },
    {
      "name": "snapshot_record_claim"
    },
    {
      "name": "source_key"
    },
    {
      "name": "systemstatistics_key"
    },
    {
      "name": "writerlock_key"
    }
  ],
  "sample_ids": [
    {
      "id": "ALPINE:v3.22:community:aardvark-dns:CVE-2024-8418:1.12.2-r0"
    },
    {
      "id": "ALPINE:v3.22:community:advancecomp:CVE-2019-9210:2.1-r2"
    },
    {
      "id": "ALPINE:v3.22:community:advancecomp:CVE-2022-35014:2.4-r0"
    },
    {
      "id": "ALPINE:v3.22:community:advancecomp:CVE-2022-35015:2.4-r0"
    },
    {
      "id": "ALPINE:v3.22:community:advancecomp:CVE-2022-35016:2.4-r0"
    },
    {
      "id": "ALPINE:v3.22:community:advancecomp:CVE-2022-35017:2.4-r0"
    },
    {
      "id": "ALPINE:v3.22:community:advancecomp:CVE-2022-35018:2.4-r0"
    },
    {
      "id": "ALPINE:v3.22:community:advancecomp:CVE-2022-35019:2.4-r0"
    },
    {
      "id": "ALPINE:v3.22:community:advancecomp:CVE-2022-35020:2.4-r0"
    },
    {
      "id": "ALPINE:v3.22:community:alertmanager:CVE-2023-40577:0.26.0-r0"
    }
  ],
  "sample_hashes_equal": true,
  "limitations": [],
  "http_checks": [
    {
      "path": "/health/ready",
      "status_code": 200
    },
    {
      "path": "/api/v1/sources",
      "status_code": 200
    },
    {
      "path": "/api/v1/weaknesses/CWE-79",
      "status_code": 200
    },
    {
      "path": "/api/v1/controls/ASVS/5.0.0/V1.1.1",
      "status_code": 200
    },
    {
      "path": "/api/v1/vulnerabilities/CVE-1999-0001",
      "status_code": 200
    },
    {
      "path": "/api/v1/vulnerabilities/CVE-1999-0002",
      "status_code": 200
    },
    {
      "path": "/api/v1/vulnerabilities/CVE-1999-0003",
      "status_code": 200
    },
    {
      "path": "/api/v1/vulnerabilities/CVE-1999-0004",
      "status_code": 200
    },
    {
      "path": "/api/v1/vulnerabilities/CVE-1999-0005",
      "status_code": 200
    }
  ],
  "fresh_directory": "C:\\Users\\User\\Desktop\\глебжан\\verix-memory\\data\\restore-tests\\glebzhan-memory-restore-43baf42c",
  "fresh_volume": "glebzhan-memory-restore-43baf42c-data",
  "dump_sha256": "8b35d7cc652c41f355821566b0ae990e83826f23acbccd25ac48b64d2d490ae4",
  "at": "2026-12-11T16:18:43.063325+00:00",
  "consistency_check": "PASSED"
}
```
