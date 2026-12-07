import '@siembox/ui/tokens.css';
import '@siembox/ui/primitives.css';
import React from 'react';
import ReactDOM from 'react-dom/client';
import { App } from './App';
import { ErrorBoundary } from './components/shared';

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <ErrorBoundary fallbackTitle="Siembox Console encountered an unexpected error.">
      <App />
    </ErrorBoundary>
  </React.StrictMode>
);
