package main

import (
	"flag"
	"log"
	"time"
	"trn/internal"
)

func main() {
	configPath := flag.String("config", "configs/client.yaml", "config file")
	message := flag.String("message", "", "одноразовая отправка: message и выход (неинтерактивный режим)")
	wait := flag.Duration("wait", 10*time.Second, "время ожидания ответа в режиме --message")
	flag.Parse()
	cfg, err := internal.LoadConfig(*configPath)
	if err != nil {
		log.Fatalf("config load: %v", err)
	}
	cli := internal.NewTRNClient(cfg)
	if err := cli.Connect(); err != nil {
		log.Fatalf("connect: %v", err)
	}
	// ExitCountry может быть пустым — тогда узел выхода выбирается случайно.
	if _, err := cli.SelectExit(cfg.ExitCountry); err != nil {
		log.Fatalf("exit select: %v", err)
	}
	if *message != "" {
		// Неинтерактивный режим: отправить сообщение и дождаться ответа.
		// UDP не обнаруживает потерю (мёртвый exit молча съедает пакеты),
		// поэтому при отсутствии ответа делается одна повторная попытка
		// на новой сессии.
		const attempts = 2
		for i := 1; i <= attempts; i++ {
			before := cli.ResponseCount()
			if err := cli.SendData([]byte(*message)); err != nil {
				log.Fatalf("send: %v", err)
			}
			time.Sleep(*wait)
			if cli.ResponseCount() > before {
				return
			}
			if i < attempts {
				log.Printf("no response after %s, retrying on a fresh session (%d/%d)", *wait, i, attempts)
				cli.DropSession()
			}
		}
		log.Printf("message sent, but no response received within %s", *wait)
		return
	}
	cli.Run()
}
