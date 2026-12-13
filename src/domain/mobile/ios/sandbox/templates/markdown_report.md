# {{ texts.title }} - {{ app_name }}

## {{ texts.summary }}

**{{ texts.generated_on }}**: {{ generated_at | datetime_format }}
**{{ texts.by }}**: {{ company_name }}
**{{ texts.app_info }}**: {{ app_name }}
**{{ texts.overall_risk }}**: {{ overall_risk | upper }}
**{{ texts.data_exposure_risk }}**: {{ risk_assessment.data_exposure_risk | upper }}
**{{ texts.bypass_risk }}**: {{ risk_assessment.bypass_risk | upper }}
**{{ texts.findings }}**: {{ finding_stats.total }}

## {{ texts.risk_assessment }}

### {{ texts.recommendations }}

{% for recommendation in risk_assessment.recommendations %}
- {{ recommendation }}
{% endfor %}

## {{ texts.findings }}

{% if result.integrated_findings %}
| {{ texts.severity }} | {{ texts.type }} | {{ texts.description }} |
|---------|------|-------------|
{% for finding in result.integrated_findings %}
| **{{ finding.severity | upper }}** | {{ finding.type }} | **{{ finding.title }}**<br>{{ finding.description }}<br>**{{ texts.impact }}:** {{ finding.impact }}<br>**{{ texts.recommendation }}:** {{ finding.recommendation }} |
{% endfor %}
{% else %}
{{ texts.no_findings }}
{% endif %}

## {{ texts.file_protection }}

| Protection Level | Count |
|------------------|-------|
| NSFileProtectionComplete | {{ file_protection.complete }} |
| NSFileProtectionCompleteUnlessOpen | {{ file_protection.complete_unless_open }} |
| NSFileProtectionCompleteUntilFirstUserAuthentication | {{ file_protection.complete_until_first_login }} |
| NSFileProtectionNone | {{ file_protection.none }} |
| Unknown | {{ file_protection.unknown }} |

## {{ texts.data_storage }}

### {{ texts.sensitive_files }}

{% if result.sensitive_files %}
| {{ texts.path }} | {{ texts.type }} | {{ texts.severity }} | Protection |
|------|------|----------|------------|
{% for file in result.sensitive_files %}
| {{ file.path }} | {{ file.type }} | **{{ file.sensitivity | upper }}** | {{ file.protection }} |
{% endfor %}
{% else %}
{{ texts.no_findings }}
{% endif %}

### Databases

{% if data_storage.databases %}
| {{ texts.path }} | Protection | Contains Sensitive Data | Tables |
|------|------------|------------------------|--------|
{% for db in data_storage.databases %}
| {{ db.path }} | {{ db.protection }} | {{ db.contains_sensitive_data }} | {{ db.tables | join(", ") }} |
{% endfor %}
{% else %}
No databases found
{% endif %}

### Plists

{% if data_storage.plists %}
| {{ texts.path }} | Protection | Contains Sensitive Data | Keys |
|------|------------|------------------------|------|
{% for plist in data_storage.plists %}
| {{ plist.path }} | {{ plist.protection }} | {{ plist.contains_sensitive_data }} | {{ plist.keys | join(", ") }} |
{% endfor %}
{% else %}
No plist files found
{% endif %}

---

{{ company_name }} &copy; {{ generated_at.year }}
{{ texts.generated_on }}: {{ generated_at | datetime_format }}
