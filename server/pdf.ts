import PDFDocument from 'pdfkit';
import type { AlertRecord, DashboardSummary, IndicatorRecord } from '../src/types';

export function buildThreatReportPdf(input: {
  generatedBy: string;
  summary: DashboardSummary;
  indicators: IndicatorRecord[];
  alerts: AlertRecord[];
}): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const doc = new PDFDocument({ margin: 44, size: 'A4' });
    const chunks: Buffer[] = [];

    doc.on('data', (chunk: Buffer) => chunks.push(chunk));
    doc.on('end', () => resolve(Buffer.concat(chunks)));
    doc.on('error', reject);

    const primary = '#0F172A';
    const accent = '#0F4C81';
    const muted = '#475569';
    const rule = '#CBD5E1';

    // Header
    doc.fontSize(20).fillColor(primary).text('Sentinel Grid', { continued: true });
    doc.fontSize(11).fillColor(accent).text('   Threat Intelligence Report', { baseline: 'alphabetic' });
    doc.moveDown(0.3);
    doc
      .fontSize(9)
      .fillColor(muted)
      .text(
        `Generated: ${new Date().toISOString()}   |   Analyst: ${input.generatedBy}   |   Storage: ${input.summary.storageMode}`,
      );
    doc.moveDown(0.5);
    doc.moveTo(44, doc.y).lineTo(551, doc.y).strokeColor(rule).lineWidth(1).stroke();
    doc.moveDown(0.9);

    // Executive Summary
    doc.fontSize(13).fillColor(primary).text('1. Executive Summary');
    doc.moveDown(0.4);
    const t = input.summary.totals;
    doc.fontSize(10).fillColor('#1E293B');
    doc.text(
      `Total Tracked Indicators: ${t.indicators}   (Live: ${t.liveIndicators}  |  DEMO: ${t.demoIndicators})`,
    );
    doc.text(
      `Severity Distribution: High (>=70): ${t.highSeverity}   |   Medium (50-69): ${t.mediumSeverity}   |   Low (<50): ${t.lowSeverity}`,
    );
    doc.text(
      `Alert Queue: Open: ${t.openAlerts}   |   Acknowledged: ${t.acknowledgedAlerts}   |   Closed: ${t.closedAlerts}`,
    );
    doc.moveDown(0.5);

    if (t.demoIndicators > 0) {
      doc
        .fontSize(8.5)
        .fillColor('#92400E')
        .text(
          'Note: Indicators marked [DEMO] originate from built-in RFC 5737 / .example sample feeds because live feed API keys are not configured.',
        );
      doc.moveDown(0.5);
    }

    // Category Breakdown
    doc.fontSize(13).fillColor(primary).text('2. Classification Distribution');
    doc.moveDown(0.35);
    doc.fontSize(9.5).fillColor('#1E293B');
    for (const row of input.summary.categories) {
      doc.text(`• ${row.category}: ${row.count} indicators`);
    }
    doc.moveDown(0.8);

    // Active Alerts
    doc.fontSize(13).fillColor(primary).text('3. Recent High-Severity Alerts');
    doc.moveDown(0.35);
    const recentAlerts = input.alerts.slice(0, 12);
    if (recentAlerts.length === 0) {
      doc.fontSize(9.5).fillColor(muted).text('No alerts recorded.');
    } else {
      for (const a of recentAlerts) {
        if (doc.y > 740) doc.addPage();
        const tag = a.isDemo ? '[DEMO] ' : '';
        doc
          .fontSize(9.2)
          .fillColor(primary)
          .text(`${tag}${a.indicatorValue} — Score ${a.score}/100 (${a.category}) — Status: ${a.status.toUpperCase()}`);
        doc
          .fontSize(8)
          .fillColor(muted)
          .text(`Sources: ${a.sources.join(', ')}   |   Created: ${a.createdAt}`);
        doc.moveDown(0.3);
      }
    }
    doc.moveDown(0.7);

    // Top Detected Threats Table
    if (doc.y > 680) doc.addPage();
    doc.fontSize(13).fillColor(primary).text('4. Detected Threat Indicators (Top 30 by Risk Score)');
    doc.moveDown(0.4);

    const topIndicators = [...input.indicators].sort((a, b) => b.score - a.score).slice(0, 30);
    if (topIndicators.length === 0) {
      doc.fontSize(9.5).fillColor(muted).text('No threat indicators ingested yet.');
    } else {
      const startX = 44;
      const drawHeader = () => {
        const y = doc.y;
        doc.fontSize(8.5).fillColor(accent);
        doc.text('Indicator', startX, y, { width: 205 });
        doc.text('Type', startX + 210, y, { width: 55 });
        doc.text('Category', startX + 270, y, { width: 65 });
        doc.text('Score', startX + 340, y, { width: 42 });
        doc.text('Band', startX + 385, y, { width: 50 });
        doc.text('Origin', startX + 438, y, { width: 70 });
        doc.moveTo(startX, y + 13).lineTo(551, y + 13).strokeColor(rule).lineWidth(0.7).stroke();
        doc.y = y + 18;
      };

      drawHeader();
      for (const ind of topIndicators) {
        if (doc.y > 750) {
          doc.addPage();
          drawHeader();
        }
        const y = doc.y;
        const truncatedValue = ind.value.length > 36 ? `${ind.value.slice(0, 33)}...` : ind.value;
        doc.fontSize(8).fillColor('#0F172A');
        doc.text(truncatedValue, startX, y, { width: 205 });
        doc.text(ind.type, startX + 210, y, { width: 55 });
        doc.text(ind.category, startX + 270, y, { width: 65 });
        doc.text(String(ind.score), startX + 340, y, { width: 42 });
        doc
          .fillColor(ind.severity === 'High' ? '#DC2626' : ind.severity === 'Medium' ? '#D97706' : '#16A34A')
          .text(ind.severity, startX + 385, y, { width: 50 });
        doc.fillColor(muted).text(ind.isDemo ? 'DEMO' : 'LIVE', startX + 438, y, { width: 70 });
        doc.y = y + 14;
      }
    }

    doc.moveDown(1.2);
    doc
      .fontSize(8)
      .fillColor(muted)
      .text('Scoring model: Category severity 40%, Feed/reputation confidence 35%, Recency 15%, Number of sources 10%.', {
        align: 'left',
      });
    doc.end();
  });
}
