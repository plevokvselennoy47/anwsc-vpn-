import ReactDOM from 'react-dom/client'
import App from './App'
import './index.css'

const rootElement = document.getElementById('root')
if (!rootElement) {
  throw new Error('Не найден элемент #root в index.html')
}

ReactDOM.createRoot(rootElement).render(<App />)
