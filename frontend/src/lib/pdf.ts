import jsPDF from 'jspdf';
import { Incident, Playbook } from '@/types';

/** Strip markdown syntax to plain text */
function stripMarkdown(md: string): string {
  return md
    .replace(/^#{1,3}\s+/gm, '')       // headings
    .replace(/\*\*(.*?)\*\*/g, '$1')    // bold
    .replace(/\*(.*?)\*/g, '$1')        // italic
    .replace(/`(.*?)`/g, '$1');         // inline code
}

function getSeverityLabel(severity: number): string {
  if (severity >= 80) return 'CRITICAL';
  if (severity >= 60) return 'HIGH';
  if (severity >= 40) return 'MEDIUM';
  return 'LOW';
}

interface IncidentWithPlaybook {
  incident: Incident;
  playbook: Playbook | null;
}

/**
 * Generate and auto-download a PDF report containing all incident playbooks.
 */
export function generatePlaybookPdf(entries: IncidentWithPlaybook[]): void {
  const doc = new jsPDF({ unit: 'mm', format: 'a4' });
  const pageWidth = doc.internal.pageSize.getWidth();
  const pageHeight = doc.internal.pageSize.getHeight();
  const margin = 15;
  const contentWidth = pageWidth - margin * 2;
  let y = margin;

  function checkPageBreak(needed: number) {
    if (y + needed > pageHeight - margin) {
      doc.addPage();
      y = margin;
    }
  }

  function drawLine() {
    doc.setDrawColor(180);
    doc.line(margin, y, pageWidth - margin, y);
    y += 4;
  }

  function addHeading(text: string, size: number) {
    checkPageBreak(size + 4);
    doc.setFontSize(size);
    doc.setFont('helvetica', 'bold');
    doc.text(text, margin, y);
    y += size * 0.5 + 2;
  }

  function addLabel(label: string, value: string) {
    checkPageBreak(8);
    doc.setFontSize(9);
    doc.setFont('helvetica', 'bold');
    doc.text(`${label}: `, margin, y);
    const labelWidth = doc.getTextWidth(`${label}: `);
    doc.setFont('helvetica', 'normal');
    const lines = doc.splitTextToSize(value, contentWidth - labelWidth);
    doc.text(lines, margin + labelWidth, y);
    y += lines.length * 4 + 2;
  }

  function addWrappedText(text: string, fontSize: number = 10) {
    doc.setFontSize(fontSize);
    doc.setFont('helvetica', 'normal');
    const lines: string[] = doc.splitTextToSize(text, contentWidth);
    for (const line of lines) {
      checkPageBreak(5);
      doc.text(line, margin, y);
      y += fontSize * 0.45 + 1;
    }
    y += 2;
  }

  // ─── Title Page ───────────────────────────────────────────
  doc.setFontSize(28);
  doc.setFont('helvetica', 'bold');
  doc.text('CRIBEyes', pageWidth / 2, 60, { align: 'center' });

  doc.setFontSize(14);
  doc.setFont('helvetica', 'normal');
  doc.text('Incident Response Report', pageWidth / 2, 72, { align: 'center' });

  doc.setFontSize(10);
  doc.text(`Generated: ${new Date().toLocaleString()}`, pageWidth / 2, 84, { align: 'center' });
  doc.text(`Incidents: ${entries.length}`, pageWidth / 2, 91, { align: 'center' });

  // ─── Per-Incident Pages ───────────────────────────────────
  for (let i = 0; i < entries.length; i++) {
    const { incident, playbook } = entries[i];
    doc.addPage();
    y = margin;

    // Incident header
    addHeading(`Incident #${incident.incident_id.substring(0, 8)}`, 16);
    drawLine();

    addLabel('Severity', `${incident.severity} (${getSeverityLabel(incident.severity)})`);
    addLabel('MITRE Tactic', String(incident.mitre_tactic ?? 'Unknown'));
    addLabel('Kill Chain Phase', String(incident.kill_chain_phase ?? 'Unknown'));
    addLabel('Composite Score', incident.composite_score.toFixed(3));
    addLabel('Temporal Score', incident.temporal_score.toFixed(3));
    addLabel('Entity Score', incident.entity_score.toFixed(3));
    addLabel('Kill Chain Score', incident.kill_chain_score.toFixed(3));

    if (incident.mitre_techniques && incident.mitre_techniques.length > 0) {
      addLabel('MITRE Techniques', incident.mitre_techniques.join(', '));
    }

    // Affected entities
    if (incident.entity_overlap) {
      const { users, ips, hosts } = incident.entity_overlap;
      if (users?.length) addLabel('Affected Users', users.join(', '));
      if (ips?.length) addLabel('Affected IPs', ips.join(', '));
      if (hosts?.length) addLabel('Affected Hosts', hosts.join(', '));
    }

    // Attack mitigations
    if (incident.attack_mitigations && incident.attack_mitigations.length > 0) {
      addLabel('Mitigations', incident.attack_mitigations.join(', '));
    }

    y += 4;
    drawLine();

    // Playbook content
    if (playbook) {
      addHeading('Response Playbook', 14);
      addLabel('Status', playbook.accepted ? 'Grounded' : 'Pending Review');
      addLabel('Revision', String(playbook.revision));
      y += 2;

      if (playbook.content) {
        const plainContent = stripMarkdown(playbook.content);
        addWrappedText(plainContent, 10);
      }

      // Grounding notes
      if (playbook.grounding_notes) {
        y += 2;
        addHeading('Grounding Notes', 12);
        addWrappedText(playbook.grounding_notes, 9);
      }

      // Event citations
      if (playbook.event_citations && playbook.event_citations.length > 0) {
        y += 2;
        addHeading('Event Citations', 12);
        addWrappedText(playbook.event_citations.join(', '), 9);
      }
    } else {
      y += 8;
      doc.setFontSize(11);
      doc.setFont('helvetica', 'italic');
      doc.text('No playbook was generated for this incident.', margin, y);
      y += 8;
    }
  }

  // Download
  const timestamp = new Date().toISOString().replace(/[:.]/g, '-').substring(0, 19);
  doc.save(`CRIBEyes-Report-${timestamp}.pdf`);
}
