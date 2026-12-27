We gladly support and appreciate anyone who is interested in contributing to OWASP Nettacker. Overall contributors may focus on developing modules or payloads, improving the core framework, language libraries, and links to media content. After reading this document you should be able to get the basic knowledge to start developing. Please note that we are using PEP8 Python code style and [GitHub Actions](https://github.com/OWASP/Nettacker/actions) for checking all new PRs automatically against supported Python versions. If you use any code/library/module with a license, add the license into external license file.

* [Code of Conduct](https://github.com/OWASP/Nettacker/blob/master/CODE_OF_CONDUCT.md)
* [Issue Template](https://github.com/OWASP/Nettacker/blob/master/.github/ISSUE_TEMPLATE.md)
* [PR Template](https://github.com/OWASP/Nettacker/blob/master/.github/PULL_REQUEST_TEMPLATE.md)
* [License](https://github.com/OWASP/Nettacker/blob/master/LICENSE)
* [External Licenses](https://github.com/OWASP/Nettacker/blob/master/EXTERNAL_LIBRARIES_LICENSES.md)

________

- [Contribution Guidelines](#contribution-guidelines)
  - [Issue Approval Required](#issue-approval-required)
  - [CVE Detection and Version Scanning](#cve-detection-and-version-scanning)
  - [AI Policy](#ai-policy)
- [Roadmap](#roadmap)
- [Creating Media and Educational Content](#creating-media-and-educational-content)
- [Contribute to Language Libraries](#contribute-to-language-libraries)
  - [Add a New Language Library](#add-a-new-language-library)
  - [Modify/Update Language Libraries](#modifyupdate-language-libraries)
- [Contribute to Modules](#contribute-to-modules)
- [Contribute to Code Functionality & API & WebUI](#code-contributions)
- [Maintainer-only updates](#maintainer-only-updates)
- [Scope and quality of pull requests](#scope-and-quality-of-pull-requests)
- [Responsible testing and sensitive information](#responsible-testing-and-sensitive-information)


# Contribution Guidelines

## Issue Approval Required

**Important**: Issue approval is required before submitting a pull request

Before starting work, contributors **must open an issue** describing the proposed change. The proposal must be reviewed and **the issue must be assigned** to a contributor by a project maintainer before a pull request is submitted.

Pull requests submitted without a corresponding maintainer-approved and assigned issue will be automatically closed. Assignment indicates that the maintainers have agreed to review the proposed work; it does not guarantee that the resulting pull request will be accepted or merged.

These are the guidelines you need to keep in mind while contributing:

* Start by familiarising yourself with the Nettacker Codebase: [Codebase Overview](CodebaseOverview.md)
* Before opening a Pull Request (PR) please check all other open issues and PRs to avoid duplicates and understand the current Work-In-Progress
* Please ensure that **all commits are signed** before submitting the PR
* Use the automated checks: run `make pre-commit` and `make test`
* Thoroughly test your code locally.
* `make test-integration` scans vulnerable and patched containers for OpenSSH (10.3p1 and 10.3_p1-r2), Vite (6.2.2 and 6.2.4), and Struts (2.3.30 and 2.3.32). It needs Docker and is not part of `make test`.
* When submitting new modules test them in your own lab VM. Where available, use a Docker image running the vulnerable software version targeted by the module to test the module.
* Please attach screenshots demonstrating that the code works as intended (if applicable)
* Be sure to add/update related documentation.

## CVE Detection and Version Scanning

**We do not accept CVE detection modules that rely solely on a product's reported version.**
Even if the version falls within the affected range, a workaround, backported security patches or a web application
firewall (WAF) rule may prevent exploitation without changing the reported version.
Reporting a vulnerability based solely on version information can therefore produce false positives and reduce confidence in Nettacker's results.

A `vuln` module must detect behaviour specific to the vulnerability. In your proposal,
explain how the module can detect that behaviour safely.

If you can only identify the product and version, or if verifying the vulnerability would
require a destructive exploit, please propose a version scan module instead.
See `nettacker/modules/scan/` for examples.

Users can compare the results of a single scan with public advisories to identify
**potential exposure** to multiple CVEs. This avoids duplicating the same version check
in a separate module for each CVE.

Before proposing a new version scan module, check whether Nettacker already provides equivalent functionality. Where appropriate, propose an improvement to an existing module to avoid duplication.


## AI Policy

* Code and comments must not be direct, unreviewed outputs of AI agents
* All AI-assisted contributions require human oversight and validation
* Ensure code logic reflects genuine understanding, not copied AI output
* The submitter must understand and be able to explain all the code being submitted
* The **submitter is the Sole Responsible Author for every line of code, comment, and design decision**
* Low-quality, automated, bulk-generated, or unsolicited AI-agent submissions may be closed without detailed review.

AI agents must not independently create or submit GitHub issues or pull requests, including draft pull requests. A human contributor must review and understand the complete changes, **personally complete the pull request template**, **verify that all commits are digitally signed**, and submit the pull request themselves.

In case of any doubts regarding the guidelines please contact the project leaders.

# Roadmap

Developers always could be aware of the OWASP Nettacker roadmap by checking

* 1- Project Management Page <https://github.com/OWASP/Nettacker/projects>
* 2- Issues Page <https://github.com/OWASP/Nettacker/issues>

# Creating Media and Educational Content

We welcome high-quality media and educational content that helps people understand, use, develop, or contribute to OWASP Nettacker.

Examples include:

* tutorials and walkthroughs;
* conference talks and workshop materials;
* demonstration videos;
* blog posts and technical articles;
* podcasts and interviews;
* installation and configuration guides;
* module-development tutorials;
* lab exercises and other educational resources.

Content may be produced in any language. Contributors are encouraged to make materials accessible to their local communities and to provide English subtitles or summaries where practical. A few media items are currently collected on the [Media](Media.md) page. 


Feel free to post your Media as a comment on [this](https://github.com/OWASP/Nettacker/issues/1) page.

Please note: Submission does not guarantee inclusion. Project maintainers may decline or remove content that is outdated, inaccurate, primarily promotional, unsafe, legally problematic, low quality, or inconsistent with OWASP values and policies.

# Contribute to Language Libraries

OWASP Nettacker is using multi-language libraries (default English) to create a better user experience. Please check `nettacker/locale/`  for the list of currently supported languages. If you are a native speaker of one of these languages, it would be a great favor to review and contribute to one of these. If any language you want to contribute is not listed, feel free to follow the below steps to add it.

## Add a New Language Library

In some cases, a language library may not yet exist. A new translation file may be added to the framework, but it must be contributed or reviewed by a **fluent native speaker** of that language:

* 1- Goto `nettacker/locale`
* 2- Name your message library in accordance with the ISO two-letter code e.g. `fa.yaml`.
In some cases we can accept a language-region identifier, for example `pt-br`.
* 3- Copy the default language lib (`en.yaml`) and start your translation.
* 4- **Please note that you should not change the key-value like `scan_started`, `options` and etc. you just need to modify the Values.**
  

## Modify/Update Language Libraries

To contribute to the existing libraries, You may go to `nettacker/locale/` select the file you want to contribute and

* 1- Translate English messages to the selected language.
* 2- Compare the language library with **English** library and add new messages to this library and translate them.
* 3- Modify the translated messages to better translations.

# Contribute to Modules

Modules exist in path `nettacker/modules/<module_category>`. Currently, we have three categories (**scan**, **brute**, **vuln**).  To start a new module you should understand what kind of protocol you want to use. The list of protocols and module functionalities are in `nettacker/core/lib/`. To understand how they work read the below example.

```yaml
info: # this section is to store information about module
  name: dir_scan
  author: OWASP Nettacker Team
  severity: 3
  description: Directory, Backup finder
  reference: https://www.zaproxy.org/docs/alerts/10095/
  profiles: # module will be added to below profiles and user can use --profile scan to run this and other modules in same profile
    - scan
    - http
    - backup
    - low_severity

payloads: # this section stores the payloads
  - library: http # the time of library, you can use multiple library if needed as an array
    steps:
      - method: get # type of request
        timeout: 3
        headers: # headers
          User-Agent: "{user_agent}" # this will be replaced by default user-agent or user input
        allow_redirects: false
        ssl: false
        url: # URL is the input we want to fuzz
          nettacker_fuzzer:
            input_format: "{{schema}}://{target}:{{ports}}/{{urls}}" # format of url
            prefix: ""
            suffix: ""
            interceptors:
            data:
              urls:
                - "administrator"
                - "admin"
                - "old"
                - "_vti_bin"
                - "_private"
                - "cgi-bin"
                - "public_html"
                - "images"
              schema:
                - "http"
                - "https"
              ports:
                - 80
                - 443
        response: # response will check if the payload were success
          condition_type: or # could be and/or
          conditions: # could be in header/content/status_code/reason/timeresponse
            status_code:
              regex: 200|403|401
              reverse: false # if true, it will reverse the regex


```

The `http` protocol uses `aiohttp`. Every key inside a step, except `method` and `response`, is passed to `aiohttp.ClientSession` as a keyword argument of the request method, so it takes `aiohttp` argument names (`ssl` instead of `verify`, `allow_redirects`, and so on). Keys placed directly under the payload (outside `steps`) are ignored. If we want to convert the yaml code to `aiohttp` it will be:

```python
import aiohttp

async with aiohttp.ClientSession() as session:
    response = await session.get(
        "https://www.owasp.org:443/url",
        timeout=3,
        ssl=False,
        allow_redirects=False,
        headers={"User-Agent": "whatever"},
    )
```

The inputs such as `ports` will be replaced by user input and 80,443 is just a default value to hold in case the user did not enter any ports. you can see all user inputs from `config.py`.

Any value that comes in an array in the YAML files will be treated as a loop and it will regenerate the request until all loops are finished.

```python
await session.get("https://www.owasp.org:443/url1", timeout=3, ssl=False, allow_redirects=False, headers={"User-Agent": "whatever"})
await session.get("https://www.owasp.org:443/url2", timeout=3, ssl=False, allow_redirects=False, headers={"User-Agent": "whatever"})
await session.get("https://www.owasp.org:443/url3", timeout=3, ssl=False, allow_redirects=False, headers={"User-Agent": "whatever"})
await session.get("https://www.owasp.org:443/url4", timeout=3, ssl=False, allow_redirects=False, headers={"User-Agent": "whatever"})
```

or

```python
dynamics: http, https, url1, url2 , url3, url4, port 80, port 443
# https
await session.get("https://www.owasp.org:443/url1", timeout=3, ssl=False, allow_redirects=False, headers={"User-Agent": "whatever"})
await session.get("https://www.owasp.org:443/url2", timeout=3, ssl=False, allow_redirects=False, headers={"User-Agent": "whatever"})
await session.get("https://www.owasp.org:443/url3", timeout=3, ssl=False, allow_redirects=False, headers={"User-Agent": "whatever"})
await session.get("https://www.owasp.org:443/url4", timeout=3, ssl=False, allow_redirects=False, headers={"User-Agent": "whatever"})
# http
await session.get("http://www.owasp.org:80/url1", timeout=3, ssl=False, allow_redirects=False, headers={"User-Agent": "whatever"})
await session.get("http://www.owasp.org:80/url2", timeout=3, ssl=False, allow_redirects=False, headers={"User-Agent": "whatever"})
await session.get("http://www.owasp.org:80/url3", timeout=3, ssl=False, allow_redirects=False, headers={"User-Agent": "whatever"})
await session.get("http://www.owasp.org:80/url4", timeout=3, ssl=False, allow_redirects=False, headers={"User-Agent": "whatever"})

# https on 80
await session.get("https://www.owasp.org:80/url1", timeout=3, ssl=False, allow_redirects=False, headers={"User-Agent": "whatever"})
await session.get("https://www.owasp.org:80/url2", timeout=3, ssl=False, allow_redirects=False, headers={"User-Agent": "whatever"})
await session.get("https://www.owasp.org:80/url3", timeout=3, ssl=False, allow_redirects=False, headers={"User-Agent": "whatever"})
await session.get("https://www.owasp.org:80/url4", timeout=3, ssl=False, allow_redirects=False, headers={"User-Agent": "whatever"})

# http on 443
await session.get("http://www.owasp.org:443/url1", timeout=3, ssl=False, allow_redirects=False, headers={"User-Agent": "whatever"})
await session.get("http://www.owasp.org:443/url2", timeout=3, ssl=False, allow_redirects=False, headers={"User-Agent": "whatever"})
await session.get("http://www.owasp.org:443/url3", timeout=3, ssl=False, allow_redirects=False, headers={"User-Agent": "whatever"})
await session.get("http://www.owasp.org:443/url4", timeout=3, ssl=False, allow_redirects=False, headers={"User-Agent": "whatever"})


```

<a id="code-contributions" name="code-contributions"></a>

# Contribute to Code Functionality & API & WebUI

Changes to Nettacker’s core framework, execution logic, protocols, configuration, database handling, API, Web UI, authentication, or other shared components require substantially stricter review than module contributions.

These changes can affect every module and user of the project. They may introduce compatibility problems, security vulnerabilities, performance regressions, data-handling issues, or changes to established behavior. Consequently, core changes normally require:

* prior discussion and explicit maintainer agreement in an open GitHub issue
* a clearly documented problem statement and proposed design
* consideration of backward compatibility
* security and threat analysis where applicable
* comprehensive automated tests;
* testing across supported Python versions and deployment methods;
* updates to all affected documentation;
* evidence that existing modules and workflows continue to operate correctly; and
* review and approval from the project maintainers.

Please do not begin a substantial core, API, or Web UI change without first opening an issue and agreeing the approach with the maintainers.

Core changes will generally take longer to review and merge than module contributions. Review time depends on the change’s complexity, security impact, compatibility implications, available volunteer-maintainer capacity, and the quality of the accompanying tests and documentation.

New contributors are therefore strongly encouraged to begin with a well-scoped new module, documentation improvement, reproducible bug report, or approved bug fix before proposing major changes to the core framework, API or WebUI.

# Maintainer-only updates

Pull requests that only update package dependencies, dependency lockfiles, or GitHub Actions are reserved for project maintainers and authorized automation bots.

This restriction helps the maintainers control software supply-chain changes, generated lockfile modifications, CI permissions, compatibility testing, and release stability.

Security issues involving a dependency or GitHub Actions workflow should still be reported through the project’s normal [issue-reporting](https://github.com/OWASP/Nettacker/issues) or [security-reporting](https://github.com/OWASP/Nettacker/security/policy) process. Contributors should describe the problem and its impact.

# Scope and quality of pull requests

Each pull request should address a single, clearly defined issue. Avoid unrelated refactoring, formatting changes, or other modifications outside the agreed scope.

Large or unrelated changes should be discussed with the maintainers first using GitHub Issues or OWASP Slack #project-nettacker channel

# Responsible testing and sensitive information

Contributors must only perform testing in environments they own or have explicit permission to test.

Before submitting screenshots, logs, test results or other supporting evidence, remove/redact credentials, API keys, authentication tokens, personal information and confidential infrastructure details.

When contributing new vulnerability detection modules or modifying existing ones, contributors are expected to demonstrate that their changes work as intended and minimise false positives and false negatives.

Where possible, contributors should establish an isolated local testing lab using Docker containers or virtual machines running both vulnerable and patched versions of the affected software.
