import { createRoot } from 'react-dom/client';
import App from './App.jsx';
import ErrorBoundary from './components/ErrorBoundary.jsx';
import './App.css';

createRoot(document.getElementById('root')).render(
  <ErrorBoundary title="Sentinel SOC could not start">
    <App />
  </ErrorBoundary>,
);
