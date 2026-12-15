"""Security Report Generator."""

from pathlib import Path
from typing import Any, Dict, List, Optional, Union, Mapping, TextIO, Set
from datetime import datetime
import json
import logging
import xml.etree.ElementTree as ET
from xml.dom import minidom
from jinja2 import Environment, FileSystemLoader, TemplateNotFound, TemplateError
from chaos_kitten.litterbox.themes import get_theme
from chaos_kitten import __version__
from chaos_kitten.exceptions import ChaosKittenReportingError, ChaosKittenError

try:
    from weasyprint import HTML
    WEASYPRINT_AVAILABLE = True
except ImportError:
    WEASYPRINT_AVAILABLE = False
    HTML = None

logger = logging.getLogger(__name__)


class Reporter:
    """Generate security scan reports.

    Supports multiple output formats:
    - HTML (with nice styling)
    - Markdown
    - JSON (for programmatic access)

    Reports include:
    - Executive summary
    - Detailed vulnerability descriptions
    - Proof of Concept scripts (curl commands)
    - Remediation suggestions
    """

    def __init__(
        self,
        output_path: Union[str, Path] = "./reports",
        output_format: str = "html",
        include_poc: bool = True,
        include_remediation: bool = True,
        theme_config: Optional[Union[str, Dict[str, Any]]] = None,
    ) -> None:
        """Initialize the reporter.

        Args:
            output_path: Directory to save reports
            output_format: Report format (html, markdown, json)
            include_poc: Include Proof of Concept scripts
            include_remediation: Include remediation suggestions
            theme_config: Theme configuration for HTML reports.
                Can be a preset name ("dark", "light", "corporate"),
                a dict of overrides, or None for the default dark theme.
        """
        self.output_path: Path = Path(output_path)
        self.output_format: str = output_format
        self.include_poc: bool = include_poc
        self.include_remediation: bool = include_remediation
        self.theme: Dict[str, Any] = get_theme(theme_config)

        # Initialize template engine
        self._setup_template_engine()

    def generate(
        self,
        scan_results: Dict[str, Any],
        target_url: str,
    ) -> Path:
        """Generate a security report.

        Args:
            scan_results: Results from the security scan
            target_url: URL that was scanned

        Returns:
            Path to the generated report file (or the last one if multiple formats)
        """
        # Create output directory
        self.output_path.mkdir(parents=True, exist_ok=True)

        formats: List[str] = [f.strip() for f in self.output_format.split(",")]
        last_output_file: Optional[Path] = None
        valid_formats: Set[str] = {"html", "pdf", "markdown", "json", "sarif", "junit"}
        
        for fmt in formats:
            if fmt not in valid_formats:
                raise ChaosKittenReportingError(f"Unknown format: '{fmt}'. Supported formats: {', '.join(sorted(valid_formats))}")
            
            # Generate filename
            report_filename: str
            # CI/CD Compatibility: If sarif, use standard names
            if fmt == "sarif":
                report_filename = "results.sarif"
            elif fmt == "junit":
                report_filename = "results.xml"
            else:
                timestamp: str = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
                report_filename = f"chaos-kitten-{timestamp}.{self._get_extension(fmt)}"

            output_file: Path = self.output_path / report_filename

            # Generate report based on format
            if fmt == "html":
                html_content = self._generate_html(scan_results, target_url)
                output_file.write_text(html_content, encoding="utf-8")
            elif fmt == "pdf":
                if not WEASYPRINT_AVAILABLE:
                    logger.warning(
                        "WeasyPrint not installed. Skipping PDF export. "
                        "Install with: pip install chaos-kitten[pdf] or pip install weasyprint"
                    )
                    continue
                html_content = self._generate_html(scan_results, target_url)
                self._generate_pdf(html_content, output_file)
            elif fmt == "markdown":
                markdown_content = self._generate_markdown(scan_results, target_url)
                output_file.write_text(markdown_content, encoding="utf-8")
            elif fmt == "sarif":
                # Recalculate summary to get flat counts
                try:
                    vulns = self._validate_vulnerability_data(scan_results)
                except Exception:
                    # Fallback if validation fails or already validated
                    vulns = scan_results.get("vulnerabilities", [])
                
                # Pass validated vulns to sarif generator to avoid double validation
                sarif_content = self._generate_sarif_from_vulns(vulns, target_url)
                
                # Also generate minimal results.json for the CI script
                # The CI script expects report.critical, report.high etc.
                summary = self._calculate_executive_summary(vulns)
                counts = summary["severity_breakdown"]

                ci_json = {
                    "critical": counts["critical"],
                    "high": counts["high"],
                    "medium": counts["medium"],
                    "low": counts["low"],
                    "total": summary["total_vulnerabilities"],
                    "vulnerabilities": vulns,
                }
                (self.output_path / "results.json").write_text(
                    json.dumps(ci_json, indent=2), encoding="utf-8"
                )
                output_file.write_text(sarif_content, encoding="utf-8")

            elif fmt == "junit":
                junit_content = self._generate_junit(scan_results, target_url)
                output_file.write_text(junit_content, encoding="utf-8")
            else:
                json_content = self._generate_json(scan_results, target_url)
                output_file.write_text(json_content, encoding="utf-8")

            last_output_file = output_file

        if last_output_file is None:
            raise ChaosKittenReportingError("No report was generated. Check that the requested format(s) are available.")

        return last_output_file

    def _get_extension(self, fmt: Optional[str] = None) -> str:
        """Get file extension for the output format."""
        format_name: str = fmt or self.output_format
        extensions: Dict[str, str] = {
            "html": "html",
            "pdf": "pdf",
            "markdown": "md",
            "json": "json",
            "sarif": "sarif",
            "junit": "xml",
        }
        return extensions.get(format_name, "txt")

    def _setup_template_engine(self) -> None:
        """Set up Jinja2 template engine with proper error handling."""
        try:
            # Get the template directory path relative to this file
            template_dir: Path = Path(__file__).parent / "templates"
            if not template_dir.exists():
                raise ChaosKittenReportingError(
                    f"Template directory not found: {template_dir}. "
                    f"Please ensure the templates directory exists in {template_dir.parent}"
                )

            # Initialize Jinja2 environment
            self.template_env: Environment = Environment(
                loader=FileSystemLoader(str(template_dir)),
                autoescape=True,  # Security: prevent XSS in HTML reports
                trim_blocks=True,
                lstrip_blocks=True,
            )

        except PermissionError as e:
            raise ChaosKittenReportingError(
                f"Permission denied accessing template directory: {template_dir}. "
                f"Please check file permissions. Original error: {e}"
            ) from e
        except Exception as e:
            logger.error(f"Failed to setup template engine: {e}")
            raise ChaosKittenReportingError(f"Template setup failed: {e}") from e

    def _load_template(self, template_name: str) -> Any:
        """Load a Jinja2 template with error handling.

        Args:
            template_name: Name of the template file to load

        Returns:
            Loaded Jinja2 template object

        Raises:
            FileNotFoundError: If template file is missing
            TemplateError: If template has syntax errors
        """
        try:
            return self.template_env.get_template(template_name)
        except TemplateNotFound as e:
            template_dir: Path = Path(__file__).parent / "templates"
            raise ChaosKittenReportingError(
                f"Template file '{template_name}' not found in {template_dir}. "
                f"Available templates: {list(template_dir.glob('*.html')) + list(template_dir.glob('*.md'))}"
            ) from e
        except TemplateError as e:
            raise ChaosKittenReportingError(
                f"Template '{template_name}' has syntax errors: {e}. "
                f"Please check the template file for valid Jinja2 syntax."
            ) from e

    def _validate_vulnerability_data(
        self, results: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        """Validate and process vulnerability findings data.

        Args:
            results: Raw scan results containing vulnerability findings

        Returns:
            List of validated vulnerability findings

        Raises:
            ValueError: If vulnerability data is invalid
            TypeError: If vulnerability data types are incorrect
        """
        if not isinstance(results, dict):
            raise ChaosKittenReportingError(f"Expected dict for results, got {type(results)}")

        # Extract vulnerabilities from results
        vulnerabilities: List[Any] = results.get("vulnerabilities", [])
        if not isinstance(vulnerabilities, list):
            raise ChaosKittenReportingError(
                f"Expected list for vulnerabilities, got {type(vulnerabilities)}"
            )

        validated_vulns: List[Dict[str, Any]] = []
        used_ids: Set[str] = set()

        for i, vuln in enumerate(vulnerabilities):
            if not isinstance(vuln, dict):
                raise ChaosKittenReportingError(f"Vulnerability {i} must be a dict, got {type(vuln)}")

            # Validate required fields
            required_fields: List[str] = ["title", "description"]
            for field in required_fields:
                if field not in vuln:
                    raise ChaosKittenReportingError(
                        f"Vulnerability {i} missing required field: {field}"
                    )
                if not isinstance(vuln[field], str) or not vuln[field].strip():
                    raise ChaosKittenReportingError(
                        f"Vulnerability {i} field '{field}' must be a non-empty string"
                    )

            # Add default values for optional fields
            validated_vuln: Dict[str, Any] = vuln.copy()
            validated_vuln.setdefault("severity", "medium")
            validated_vuln.setdefault("proof_of_concept", "")
            validated_vuln.setdefault(
                "remediation", "No remediation guidance available."
            )
            validated_vuln.setdefault("endpoint", "")
            validated_vuln.setdefault("method", "GET")

            # Handle ID assignment and uniqueness validation
            vuln_id: str = vuln.get("id", f"vuln_{i}")
            if vuln_id in used_ids:
                # Generate a unique ID if duplicate found
                counter: int = 1
                original_id: str = vuln_id
                while vuln_id in used_ids:
                    vuln_id = f"{original_id}_{counter}"
                    counter += 1
                logger.warning(
                    f"Warning: Duplicate vulnerability ID '{original_id}' found, using '{vuln_id}' instead"
                )

            validated_vuln["id"] = vuln_id
            used_ids.add(vuln_id)

            # Validate severity level
            valid_severities: List[str] = ["critical", "high", "medium", "low"]
            if validated_vuln["severity"].lower() not in valid_severities:
                logger.warning(
                    f"Warning: Invalid severity '{validated_vuln['severity']}' for vulnerability {i}, defaulting to 'medium'"
                )
                validated_vuln["severity"] = "medium"
            else:
                validated_vuln["severity"] = validated_vuln["severity"].lower()

            validated_vulns.append(validated_vuln)

        return validated_vulns

    def _calculate_executive_summary(
        self, vulnerabilities: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """Calculate executive summary statistics from vulnerability findings.

        Args:
            vulnerabilities: List of validated vulnerability findings

        Returns:
            Dictionary containing executive summary statistics
        """
        total_vulns: int = len(vulnerabilities)

        # Count by severity
        severity_counts: Dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0}

        for vuln in vulnerabilities:
            severity: str = vuln.get("severity", "medium").lower()
            if severity in severity_counts:
                severity_counts[severity] += 1

        return {
            "total_vulnerabilities": total_vulns,
            "severity_breakdown": severity_counts,
            "endpoints_tested": len(
                set(
                    vuln.get("endpoint", "")
                    for vuln in vulnerabilities
                    if vuln.get("endpoint")
                )
            ),
        }

    def _process_vulnerability_for_display(
        self, vuln: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Process a vulnerability for display in templates.

        Args:
            vuln: Raw vulnerability data

        Returns:
            Processed vulnerability data with display formatting
        """
        severity: str = vuln.get("severity", "medium").lower()

        # Map severity to CSS classes
        severity_mapping: Dict[str, Dict[str, str]] = {
            "critical": {"class": "severity-critical", "color": "red"},
            "high": {"class": "severity-high", "color": "orange"},
            "medium": {"class": "severity-medium", "color": "yellow"},
            "low": {"class": "severity-low", "color": "green"},
        }

        severity_info: Dict[str, str] = severity_mapping.get(severity, severity_mapping["medium"])

        processed: Dict[str, Any] = vuln.copy()
        processed.update(
            {
                "severity_class": severity_info["class"],
                "severity_color": severity_info["color"],
                "cat_message": (
                    f"🐱 I found a shiny secret! {severity.title()} severity issue."
                    if "Secret" in vuln.get("title", "") or "Key" in vuln.get("title", "")
                    else
                    f"🐱 I knocked this vase over! Found {severity} severity issue."
                ),
                "poc": vuln.get(
                    "proof_of_concept", ""
                ),  # Map proof_of_concept to poc for template
            }
        )

        return processed

    def _generate_pdf(self, html_content: str, output_path: Path) -> None:
        """Generate PDF report from HTML content using WeasyPrint.

        Args:
            html_content: Rendered HTML content string
            output_path: Path to save the PDF file
        """
        try:
            template_dir: Path = Path(__file__).parent / "templates"
            HTML(string=html_content, base_url=str(template_dir)).write_pdf(target=output_path)
            logger.info(f"Generated PDF report: {output_path}")
        except Exception as e:
            logger.error(f"Failed to generate PDF report: {e}")
            raise ChaosKittenReportingError(f"Failed to generate PDF report: {e}") from e


    def _generate_html(self, results: Dict[str, Any], target: str) -> str:
            """Generate HTML report using Jinja2 template.

            Args:
                results: Vulnerability scan results
                target: Target URL that was scanned

            Returns:
                Generated HTML report content

            Raises:
                TemplateError: If template rendering fails
                ValueError: If vulnerability data is invalid
            """
            try:
                # Validate and process vulnerability data
                vulnerabilities = self._validate_vulnerability_data(results)

                # Calculate executive summary
                summary = self._calculate_executive_summary(vulnerabilities)

                # Process vulnerabilities for display
                processed_vulns = [
                    self._process_vulnerability_for_display(vuln)
                    for vuln in vulnerabilities
                ]

                # Prepare template context
                context = {
                    "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "target_url": target,
                    "version": __version__,
                    "endpoints_tested": summary["endpoints_tested"],
                    "total_vulns": summary["total_vulnerabilities"],
                    "critical_count": summary["severity_breakdown"]["critical"],
                    "high_count": summary["severity_breakdown"]["high"],
                    "medium_count": summary["severity_breakdown"]["medium"],
                    "low_count": summary["severity_breakdown"]["low"],
                    "vulnerabilities": processed_vulns,
                    "theme": self.theme,
                }

                # Load and render template
                template = self._load_template("report.html")
                return str(template.render(**context))

            except (ValueError, TypeError) as e:
                raise ChaosKittenReportingError(f"Invalid vulnerability data: {e}") from e
            except TemplateError as e:
                raise ChaosKittenReportingError(f"HTML template rendering failed: {e}") from e

    
    def _generate_markdown(self, results: Dict[str, Any], target: str) -> str:
            """Generate Markdown report using Jinja2 template.

            Args:
                results: Vulnerability scan results
                target: Target URL that was scanned

            Returns:
                Generated Markdown report content

            Raises:
                TemplateError: If template rendering fails
                ValueError: If vulnerability data is invalid
            """
            try:
                # Validate and process vulnerability data
                vulnerabilities = self._validate_vulnerability_data(results)

                # Calculate executive summary
                summary = self._calculate_executive_summary(vulnerabilities)

                # Process vulnerabilities for display (Markdown doesn't need CSS classes)
                processed_vulns = []
                for vuln in vulnerabilities:
                    processed = vuln.copy()
                    processed["cat_message"] = (
                        f"🐱 I knocked this vase over! Found {vuln.get('severity', 'medium')} severity issue."
                    )
                    processed["poc"] = vuln.get(
                        "proof_of_concept", ""
                    )  # Map proof_of_concept to poc for template
                    processed_vulns.append(processed)

                # Prepare template context
                context = {
                    "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "target_url": target,
                    "version": __version__,
                    "endpoints_tested": summary["endpoints_tested"],
                    "total_vulns": summary["total_vulnerabilities"],
                    "critical_count": summary["severity_breakdown"]["critical"],
                    "high_count": summary["severity_breakdown"]["high"],
                    "medium_count": summary["severity_breakdown"]["medium"],
                    "low_count": summary["severity_breakdown"]["low"],
                    "vulnerabilities": processed_vulns,
                    "endpoints": [  # Mock endpoint data for template
                        {
                            "method": vuln.get("method", "GET"),
                            "path": vuln.get("endpoint") or "/unknown",
                            "status": "Tested",
                        }
                        for vuln in vulnerabilities
                    ],
                    "time_taken": "< 1 minute",  # Mock timing data
                }

                # Load and render template
                template = self._load_template("report.md")
                return str(template.render(**context))

            except (ValueError, TypeError) as e:
                raise ChaosKittenReportingError(f"Invalid vulnerability data: {e}") from e
            except TemplateError as e:
                raise ChaosKittenReportingError(f"Markdown template rendering failed: {e}") from e

    
    def _generate_json(self, results: Dict[str, Any], target: str) -> str:
            """Generate JSON report.

            Args:
                results: Vulnerability scan results
                target: Target URL that was scanned

            Returns:
                Generated JSON report content
            """
            try:
                # Validate and process vulnerability data
                vulnerabilities = self._validate_vulnerability_data(results)

                # Calculate executive summary
                summary = self._calculate_executive_summary(vulnerabilities)

                # Prepare JSON structure
                report_data = {
                    "metadata": {
                        "generated_at": datetime.now().isoformat(),
                        "target_url": target,
                        "tool_version": __version__,
                        "report_format": "json",
                    },
                    "executive_summary": summary,
                    "vulnerabilities": vulnerabilities,
                }

                return json.dumps(report_data, indent=2, ensure_ascii=False)

            except (ValueError, TypeError) as e:
                raise ChaosKittenReportingError(f"Invalid vulnerability data for JSON export: {e}") from e

    
    def _generate_sarif_from_vulns(self, vulnerabilities: List[Dict[str, Any]], target: str) -> str:
            """Generate SARIF report from validated vulnerabilities.

            Args:
                vulnerabilities: List of validated vulnerability findings
                target: Target URL that was scanned

            Returns:
                Generated SARIF report content
            """
            try:
                rules: List[Dict[str, Any]] = []
                sarif_results = []
                rule_indices = {}

                for index, vuln in enumerate(vulnerabilities):
                    vuln_type = vuln.get("type", "unknown")

                    # Add rule if not exists
                    if vuln_type not in rule_indices:
                        rule_indices[vuln_type] = len(rules)
                        rules.append(
                            {
                                "id": vuln_type,
                                "name": vuln.get("title", vuln_type),
                                "shortDescription": {
                                    "text": vuln.get("title", vuln_type)
                                },
                                "fullDescription": {"text": vuln.get("description", "")},
                                "help": {"text": vuln.get("remediation", "")},
                                "helpUri": "https://github.com/Last-Neuron/chaos-kitten",
                                "defaultConfiguration": {
                                    "level": self._map_severity_to_sarif(
                                        vuln.get("severity", "medium")
                                    )
                                },
                            }
                        )

                    # Add result
                    sarif_results.append(
                        {
                            "ruleId": vuln_type,
                            "ruleIndex": rule_indices[vuln_type],
                            "level": self._map_severity_to_sarif(
                                vuln.get("severity", "medium")
                            ),
                            "message": {"text": vuln.get("description", "")},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {
                                            # Use endpoint as location, fallback to target if empty
                                            "uri": vuln.get("endpoint") or target
                                        }
                                    }
                                }
                            ],
                            "properties": {
                                "payload": vuln.get("payload", ""),
                                "proof_of_concept": vuln.get("proof_of_concept", ""),
                                "remediation": vuln.get("remediation", ""),
                                "evidence": vuln.get("evidence", "")
                            }
                        }
                    )

                sarif_report = {
                    "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
                    "version": "2.1.0",
                    "runs": [
                        {
                            "tool": {
                                "driver": {
                                    "name": "chaos-kitten",
                                    "version": __version__,
                                    "rules": rules,
                                }
                            },
                            "results": sarif_results,
                        }
                    ],
                }

                return json.dumps(sarif_report, indent=2)

            except Exception as e:
                raise ChaosKittenReportingError(f"Failed to generate SARIF report: {e}") from e

    
    def _map_severity_to_sarif(self, severity: str) -> str:
            """Map severity to SARIF level."""
            severity = severity.lower()
            if severity in ["critical", "high"]:
                return "error"
            elif severity == "medium":
                return "warning"
            else:
                return "note"

    
    def _generate_junit(self, results: Dict[str, Any], target: str) -> str:
        """Generate JUnit XML report.

        Args:
            results: Vulnerability scan results
            target: Target URL that was scanned

        Returns:
            Generated JUnit XML report content
        """
        try:
            vulnerabilities = self._validate_vulnerability_data(results)
            summary = self._calculate_executive_summary(vulnerabilities)
            
            # Create root element <testsuites>
            testsuites = ET.Element("testsuites")
            testsuites.set("name", "Chaos Kitten Security Scan")
            testsuites.set("tests", str(summary["total_vulnerabilities"]))
            testsuites.set("failures", str(summary["severity_breakdown"]["critical"] + summary["severity_breakdown"]["high"]))
            testsuites.set("time", "0")

            for severity in ["critical", "high", "medium", "low"]:
                count = summary["severity_breakdown"].get(severity, 0)
                if count == 0:
                    continue
                    
                suite = ET.SubElement(testsuites, "testsuite")
                suite.set("name", f"Security Vulnerabilities - {severity.title()}")
                suite.set("tests", str(count))
                suite.set("failures", str(count) if severity in ["critical", "high"] else "0")
                
                severity_vulns = [v for v in vulnerabilities if v.get("severity", "medium").lower() == severity]
                
                for vuln in severity_vulns:
                    testcase = ET.SubElement(suite, "testcase")
                    testcase.set("name", vuln.get("title", "Unknown Vulnerability"))
                    testcase.set("classname", f"Security.{severity.title()}.{vuln.get('type', 'generic')}")
                    testcase.set("time", "0")
                    
                    if severity in ["critical", "high"]:
                        failure = ET.SubElement(testcase, "failure")
                        failure.set("message", vuln.get("description", ""))
                        failure.set("type", vuln.get("type", "SecurityVulnerability"))
                        failure.text = (
                            f"Severity: {severity.upper()}\n"
                            f"Endpoint: {vuln.get('endpoint', 'Unknown')}\n"
                            f"Remediation: {vuln.get('remediation', '')}\n"
                            f"Proof of Concept: {vuln.get('proof_of_concept', '')}"
                        )
                    else:
                        system_out = ET.SubElement(testcase, "system-out")
                        system_out.text = (
                            f"Severity: {severity.upper()}\n"
                            f"Description: {vuln.get('description', '')}\n"
                            f"Endpoint: {vuln.get('endpoint', 'Unknown')}\n"
                            f"Remediation: {vuln.get('remediation', '')}"
                        )

            xml_str = ET.tostring(testsuites, encoding="utf-8")
            parsed = minidom.parseString(xml_str)
            return parsed.toprettyxml(indent="  ")

        except Exception as e:
            raise ChaosKittenReportingError(f"Failed to generate JUnit report: {e}") from e
