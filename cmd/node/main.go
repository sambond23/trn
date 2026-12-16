// trn — единый бинарник сети TRN.
//
//	trn.exe                        режим узла: сервер + клиент сети
//	trn.exe --message "текст"      клиентский режим: отправить сообщение,
//	                              дождаться ответа и завершиться
//	trn.exe --chat                 клиентский режим: интерактивный ввод
//	trn.exe --config=file.yaml     явный конфиг (иначе configs/node.yaml,
//	                              если существует, иначе значения по умолчанию)
//
// Узел и клиент — это одна программа: узел сам является и сервером
// (слушает порты, маршрутизирует, отдаёт реестр), и клиентом сети
// (подключается к другим узлам). Клиентский режим (--message/--chat) —
// это приложение пользователя, генерирующее трафик через сеть.
package main

import (
	"flag"
	"log"
	"os"
	"time"
	"trn/internal"
)

func main() {
	configPath := flag.String("config", "", "путь к конфигу (по умолчанию configs/node.yaml, если есть, иначе значения по умолчанию)")
	message := flag.String("message", "", "клиентский режим: отправить одно сообщение и дождаться ответа")
	chat := flag.Bool("chat", false, "клиентский режим: интерактивный ввод сообщений")
	wait := flag.Duration("wait", 10*time.Second, "время ожидания ответа в режиме --message")
	flag.Parse()

	cfg := loadConfig(*configPath)

	if *message != "" || *chat {
		runClientMode(cfg, *message, *chat, *wait)
		return
	}
	runNodeMode(cfg)
}

// loadConfig: явный путь — обязателен; без пути — configs/node.yaml,
// если существует, иначе чисто встроенные значения по умолчанию
// (zero-config запуск).
func loadConfig(path string) *internal.Config {
	if path == "" {
		if _, err := os.Stat("configs/node.yaml"); err == nil {
			path = "configs/node.yaml"
		}
	}
	cfg, err := internal.LoadConfig(path)
	if err != nil {
		log.Fatalf("config load: %v", err)
	}
	return cfg
}

func runNodeMode(cfg *internal.Config) {
	node := internal.NewUniversalNode(cfg)
	if err := node.Start(); err != nil {
		log.Fatalf("node start: %v", err)
	}
	select {}
}

func runClientMode(cfg *internal.Config, message string, chat bool, wait time.Duration) {
	cli := internal.NewTRNClient(cfg)
	if err := cli.Connect(); err != nil {
		log.Fatalf("connect: %v", err)
	}
	// ExitCountry может быть пустым — тогда узел выхода выбирается случайно.
	if _, err := cli.SelectExit(cfg.ExitCountry); err != nil {
		log.Fatalf("exit select: %v", err)
	}
	if message != "" {
		// UDP не обнаруживает потерю (мёртвый exit молча съедает пакеты),
		// поэтому при отсутствии ответа делается одна повторная попытка
		// на новой сессии.
		const attempts = 2
		for i := 1; i <= attempts; i++ {
			before := cli.ResponseCount()
			if err := cli.SendData([]byte(message)); err != nil {
				log.Fatalf("send: %v", err)
			}
			time.Sleep(wait)
			if cli.ResponseCount() > before {
				return
			}
			if i < attempts {
				log.Printf("no response after %s, retrying on a fresh session (%d/%d)", wait, i, attempts)
				cli.DropSession()
			}
		}
		log.Printf("message sent, but no response received within %s", wait)
		return
	}
	cli.Run()
}
