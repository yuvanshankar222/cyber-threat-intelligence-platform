import React, { useCallback, useEffect, useState } from 'react';
import { Upload, Download } from 'lucide-react';
import { api, ApiError } from '../api';
import type { ModelEvaluation, Role, ThreatCategory } from '../types';

interface ModelEvaluationViewProps {
  role: Role;
}

const SAMPLE_CSV = `text,label
"credential harvesting fake microsoft 365 login portal",phishing
"spoofed banking sign in page password reset lure",phishing
"docuSign phishing link stealing corporate credentials",phishing
"mirai botnet ddos telnet scanner iot router",botnet
"emotet botnet spam wave ssh brute force relay",botnet
"qakbot infected node polling dga domains",botnet
"lockbit ransomware payload encrypts files drops note",malware
"redline infostealer trojan steals browser cookies",malware
"packed executable dropper loads shellcode memory",malware
"nation state apt zero day vpn espionage implant",APT
"apt29 cloud token forgery identity federation attack",APT
"supply chain signed update backdoor espionage",APT
`;

export function ModelEvaluationView({ role }: ModelEvaluationViewProps) {
  const [evaluation, setEvaluation] = useState<ModelEvaluation | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [uploadStatus, setUploadStatus] = useState<string | null>(null);
  const [uploading, setUploading] = useState(false);

  const [sampleText, setSampleText] = useState('');
  const [prediction, setPrediction] = useState<{
    category: ThreatCategory;
    confidence: number;
    probabilities: Record<ThreatCategory, number>;
  } | null>(null);
  const [predicting, setPredicting] = useState(false);

  const loadEval = useCallback(async () => {
    setLoading(true);
    try {
      const res = await api.getModelEvaluation();
      setEvaluation(res.evaluation);
      setError(null);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unable to load model evaluation.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadEval();
  }, [loadEval]);

  const handleFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setError(null);
    setUploadStatus(null);
    setUploading(true);
    try {
      const csv = await file.text();
      const res = await api.trainModelCsv({ csv, datasetName: file.name });
      setEvaluation(res.evaluation);
      setUploadStatus(
        `Model retrained on ${res.evaluation.totalSamples} valid rows (${res.skippedRows} skipped) using stratified 80/20 split.`,
      );
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'CSV training failed.');
    } finally {
      setUploading(false);
      e.target.value = '';
    }
  };

  const handlePredict = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!sampleText.trim()) return;
    setPredicting(true);
    setError(null);
    try {
      const res = await api.predictThreat(sampleText.trim());
      setPrediction(res);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Classification failed.');
    } finally {
      setPredicting(false);
    }
  };

  const downloadTemplate = () => {
    const blob = new Blob([SAMPLE_CSV], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'sentinel-grid-training-template.csv';
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 5000);
  };

  if (loading) {
    return <div className="h-64 bg-white border border-slate-200 rounded-lg animate-pulse" />;
  }

  return (
    <div className="space-y-6">
      {error && (
        <div role="alert" className="bg-red-50 border border-red-200 rounded-lg px-4 py-3 text-sm text-red-700">
          {error}
        </div>
      )}
      {uploadStatus && (
        <div className="bg-emerald-50 border border-emerald-200 rounded-lg px-4 py-3 text-sm text-emerald-800">
          {uploadStatus}
        </div>
      )}

      {evaluation && (
        <>
          {/* Summary KPIs */}
          <section className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="bg-white border border-slate-200 rounded-lg p-5">
              <p className="text-xs font-medium text-slate-500">Held-out accuracy (20%)</p>
              <p className="mt-2 text-3xl font-semibold text-slate-900 tabular-nums">
                {(evaluation.accuracy * 100).toFixed(1)}%
              </p>
              <p className="mt-1 text-xs text-slate-500 tabular-nums">
                {evaluation.testSamples} test / {evaluation.trainSamples} train rows
              </p>
            </div>
            <div className="bg-white border border-slate-200 rounded-lg p-5">
              <p className="text-xs font-medium text-slate-500">Macro F1 score</p>
              <p className="mt-2 text-3xl font-semibold text-slate-900 tabular-nums">
                {(evaluation.macroF1 * 100).toFixed(1)}%
              </p>
              <p className="mt-1 text-xs text-slate-500 tabular-nums">
                Weighted F1: {(evaluation.weightedF1 * 100).toFixed(1)}%
              </p>
            </div>
            <div className="bg-white border border-slate-200 rounded-lg p-5">
              <p className="text-xs font-medium text-slate-500">Vocabulary (1–2 grams)</p>
              <p className="mt-2 text-3xl font-semibold text-slate-900 tabular-nums">{evaluation.vocabularySize}</p>
              <p className="mt-1 text-xs text-slate-500 tabular-nums">
                Unknown threshold: {Math.round(evaluation.confidenceThreshold * 100)}%
              </p>
            </div>
            <div className="bg-white border border-slate-200 rounded-lg p-5">
              <p className="text-xs font-medium text-slate-500">Dataset source</p>
              <p className="mt-2 text-sm font-semibold text-slate-900 truncate" title={evaluation.datasetName}>
                {evaluation.datasetName}
              </p>
              <p className="mt-1 text-xs text-slate-500">{evaluation.datasetSource}</p>
            </div>
          </section>

          {evaluation.note && (
            <p className="text-xs text-slate-600 bg-white border border-slate-200 rounded-lg px-4 py-2.5">
              {evaluation.note} Model version: <span className="font-mono">{evaluation.modelVersion}</span>.
            </p>
          )}

          {/* Per-class Precision / Recall / F1 + Confusion Matrix */}
          <section className="grid grid-cols-1 xl:grid-cols-2 gap-6">
            <div className="bg-white border border-slate-200 rounded-lg p-6">
              <h2 className="text-base font-semibold text-slate-900">Per-class metrics (stratified 20% test set)</h2>
              <div className="mt-4 overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-slate-200 text-slate-600">
                      <th className="py-2.5 pr-4">Class</th>
                      <th className="py-2.5 px-3 text-right">Precision</th>
                      <th className="py-2.5 px-3 text-right">Recall</th>
                      <th className="py-2.5 px-3 text-right">F1</th>
                      <th className="py-2.5 pl-3 text-right">Support</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 tabular-nums font-mono">
                    {evaluation.perClass.map((row) => (
                      <tr key={row.label}>
                        <td className="py-2.5 pr-4 font-sans font-medium text-slate-900">{row.label}</td>
                        <td className="py-2.5 px-3 text-right text-slate-700">{(row.precision * 100).toFixed(1)}%</td>
                        <td className="py-2.5 px-3 text-right text-slate-700">{(row.recall * 100).toFixed(1)}%</td>
                        <td className="py-2.5 px-3 text-right font-semibold text-slate-900">
                          {(row.f1 * 100).toFixed(1)}%
                        </td>
                        <td className="py-2.5 pl-3 text-right text-slate-500">{row.support}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="bg-white border border-slate-200 rounded-lg p-6">
              <h2 className="text-base font-semibold text-slate-900">Confusion matrix</h2>
              <p className="text-xs text-slate-500 mt-1">Rows = actual label, Columns = predicted label.</p>
              <div className="mt-4 overflow-x-auto">
                <table className="w-full border-collapse text-xs">
                  <thead>
                    <tr>
                      <th className="py-2 pr-2 text-left text-slate-500 font-medium">Actual \ Pred</th>
                      {evaluation.labels.map((lbl) => (
                        <th key={lbl} className="py-2 px-2 text-center font-medium text-slate-700">
                          {lbl}
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {evaluation.confusionMatrix.map((row, rIdx) => {
                      const rowMax = Math.max(1, ...row);
                      return (
                        <tr key={evaluation.labels[rIdx]}>
                          <td className="py-2 pr-2 font-medium text-slate-900">{evaluation.labels[rIdx]}</td>
                          {row.map((cell, cIdx) => {
                            const isDiag = rIdx === cIdx;
                            const intensity = cell / rowMax;
                            const bg = isDiag
                              ? `rgba(15, 76, 129, ${Math.max(0.12, intensity * 0.85)})`
                              : cell > 0
                              ? `rgba(220, 38, 38, ${Math.max(0.14, intensity * 0.65)})`
                              : '#F8FAFC';
                            const textColor =
                              (isDiag && intensity > 0.55) || (!isDiag && cell > 0 && intensity > 0.6)
                                ? '#FFFFFF'
                                : '#0F172A';
                            return (
                              <td
                                key={cIdx}
                                className="py-2.5 px-2 text-center font-mono tabular-nums border border-white rounded"
                                style={{ backgroundColor: bg, color: textColor }}
                              >
                                {cell}
                              </td>
                            );
                          })}
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          </section>
        </>
      )}

      {/* Upload Labelled CSV (Admin only) + Interactive Test Classifier */}
      <section className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-white border border-slate-200 rounded-lg p-6">
          <h2 className="text-base font-semibold text-slate-900">Upload labelled training CSV</h2>
          <p className="text-xs text-slate-500 mt-1">
            Required columns: <code className="font-mono bg-slate-100 px-1 py-0.5 rounded">text,label</code>. Accepted
            labels: phishing, botnet, malware, APT. Evaluated on a stratified 80/20 split.
          </p>

          <div className="mt-5 flex flex-wrap items-center gap-3">
            {role === 'admin' ? (
              <label className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-[#0F4C81] hover:bg-[#0D3E69] rounded-lg cursor-pointer">
                <Upload className="w-4 h-4" aria-hidden="true" />
                <span>{uploading ? 'Training...' : 'Upload CSV & retrain'}</span>
                <input
                  type="file"
                  accept=".csv,text/csv"
                  disabled={uploading}
                  onChange={(e) => void handleFileChange(e)}
                  className="sr-only"
                />
              </label>
            ) : (
              <p className="text-xs text-slate-500">Only Administrators can upload datasets and retrain the model.</p>
            )}

            <button
              type="button"
              onClick={downloadTemplate}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 border border-slate-300 rounded-lg hover:bg-slate-50 cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" aria-hidden="true" />
              Download sample CSV
            </button>
          </div>
        </div>

        <div className="bg-white border border-slate-200 rounded-lg p-6">
          <h2 className="text-base font-semibold text-slate-900">Test classifier</h2>
          <p className="text-xs text-slate-500 mt-1">
            Enter any threat description or indicator context. Returns &ldquo;unknown&rdquo; when confidence is below
            threshold.
          </p>
          <form onSubmit={handlePredict} className="mt-4 space-y-3">
            <label htmlFor="predict-text" className="sr-only">Threat description</label>
            <input
              id="predict-text"
              type="text"
              value={sampleText}
              onChange={(e) => setSampleText(e.target.value)}
              placeholder="e.g. spoofed outlook login page harvesting mfa tokens"
              className="w-full px-3.5 py-2 text-sm border border-slate-300 rounded-lg focus:border-[#0F4C81] focus:outline-none"
            />
            <button
              type="submit"
              disabled={predicting || !sampleText.trim()}
              className="px-4 py-2 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 disabled:opacity-50 rounded-lg cursor-pointer"
            >
              {predicting ? 'Classifying...' : 'Classify text'}
            </button>
          </form>

          {prediction && (
            <div className="mt-4 pt-4 border-t border-slate-100 text-xs space-y-1.5">
              <p className="text-sm font-medium text-slate-900">
                Predicted: <span className="text-[#0F4C81]">{prediction.category}</span>{' '}
                <span className="font-mono text-slate-500 tabular-nums">
                  ({(prediction.confidence * 100).toFixed(1)}% top confidence)
                </span>
              </p>
              <div className="flex flex-wrap gap-x-4 gap-y-1 font-mono text-slate-600 tabular-nums">
                {Object.entries(prediction.probabilities).map(([k, v]) => (
                  <span key={k}>
                    {k}: {(v * 100).toFixed(1)}%
                  </span>
                ))}
              </div>
            </div>
          )}
        </div>
      </section>
    </div>
  );
}
