import { useState } from 'react';
import { ArrowRight, BookOpen, Search } from 'lucide-react';
import guide from '../../../docs/USER_GUIDE.md?raw';
import type { NavTab } from './Sidebar';

const [intro, ...sections] = guide.trim().split(/^## /m);
const links: [NavTab, string][] = [
  ['dashboard', 'Overview'], ['apps', 'Applications'], ['apps', 'Applications'],
  ['websites', 'Websites & IPs'], ['diagnostics', 'Leak Audit'],
  ['monitor', 'Live Monitor'], ['settings', 'Settings'],
];
const topics = sections.map((section, index) => {
  const [title, ...steps] = section.trim().split(/\r?\n\d+\. /);
  return { title, steps, link: links[index] ?? links[0], search: section.toLowerCase() };
});

export function HelpView({ navigate }: { navigate: (tab: NavTab) => void }) {
  const [query, setQuery] = useState('');
  const words = query.toLowerCase().trim().split(/\s+/);
  const matches = topics.filter(topic => words.every(word => topic.search.includes(word)));
  return (
    <section className="mx-auto max-w-3xl space-y-4 pb-6 text-sm text-slate-300">
      <h1 className="flex items-center gap-2 text-xl font-semibold text-white">
        <BookOpen className="text-cyan-400" /> Help &amp; setup
      </h1>
      <p className="leading-6">{intro.slice(intro.indexOf('\n')).trim()}</p>
      <label className="flex gap-3 items-center rounded-xl bg-slate-900 border border-slate-700 px-4 py-3 focus-within:border-cyan-400">
        <Search size={17} />
        <input type="search" aria-label="Search help" className="w-full bg-transparent text-white"
          placeholder="Search for Chrome, offline, backup…" value={query} onChange={e => setQuery(e.target.value)} />
      </label>
      <p role="status" className="text-xs text-slate-400">{matches.length ? matches.length + ' of ' + topics.length + ' topics' : 'No topics found. Try “VPN” or “app”.'}
        {query && <button className="ml-3 underline text-cyan-300" onClick={() => setQuery('')}>Clear search</button>}
      </p>
      {matches.map(({ title, steps, link }) => (
        <details key={title + String(!!query.trim())} open={!!query.trim() || title === topics[0].title}
          className="rounded-xl bg-slate-900 border border-slate-800 px-5">
          <summary className="py-4 font-semibold text-white cursor-pointer marker:text-cyan-400">{title}</summary>
          <ol className="list-decimal pl-5 space-y-2 leading-6 marker:text-cyan-300">
            {steps.map(step => <li className="pl-1" key={step}>{step}</li>)}
          </ol>
          <button className="my-4 inline-flex items-center gap-2 font-semibold text-cyan-300 hover:underline"
            onClick={() => navigate(link[0])}>Open {link[1]} <ArrowRight size={15} /></button>
        </details>
      ))}
    </section>
  );
}
