import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { HashRouter } from 'react-router-dom';
import { GatewayProvider } from './hooks/useGateway';
import App from './App';
import './index.css';

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <HashRouter>
      <GatewayProvider>
        <App />
      </GatewayProvider>
    </HashRouter>
  </StrictMode>,
);
